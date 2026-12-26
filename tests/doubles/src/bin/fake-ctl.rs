//! Stands in for `fv up --ctl`: it listens on `<run-dir>/<iface>.ctl` and `.mesh` and answers
//! from recorded replies, one JSON line each way. It takes the arguments of `fv up` and reads
//! only `--run-dir`, `--iface` and `--replies`. A line the mesh socket was not to get is kept in
//! `unexpected.log`.
//!
//! `--replies <folder>` answers from files there, read at each request: `<cmd>.json` on the ctl
//! socket (also for a command that nothing is recorded for, such as `signout` or
//! `link_preview`), and `mesh_<cmd>.json` on the mesh socket, for the four requests it may get.
//!
//! The real engine makes its two sockets in `/run/forestvpn` whatever `--run-dir` says; only its
//! files go to the run folder. Code that talks to the real one uses `Client::here()`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use serde_json::{json, Value};

const STATUS: &str = include_str!("../../ctl/status.json");
const LOCATIONS: &str = include_str!("../../ctl/locations.json");
const PAIR: &str = include_str!("../../ctl/pair_begin.json");
const PAUSE: &str = include_str!("../../ctl/pause.json");
const MESH: &str = include_str!("../../ctl/mesh.json");

fn value(text: &str) -> Value {
    serde_json::from_str(text).expect("a recorded reply")
}

fn keep(dir: &Path, line: &str) -> Value {
    let mut log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("unexpected.log"))
        .unwrap();
    writeln!(log, "{line}").unwrap();
    json!({"ok": false, "error": "not_yet"})
}

/// The reply in `<folder>/<name>.json`, if there is one. A command is lower case letters and
/// underscores, so a request cannot name a file elsewhere.
fn given(replies: Option<&Path>, prefix: &str, request: &Value) -> Option<Value> {
    let cmd = request["cmd"].as_str()?;
    if !cmd.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        return None;
    }
    let path = replies?.join(format!("{prefix}{cmd}.json"));
    fs::read_to_string(path).ok().map(|text| value(&text))
}

fn ctl(line: &str, replies: Option<&Path>) -> Value {
    let request: Value = serde_json::from_str(line).unwrap_or_default();
    if let Some(reply) = given(replies, "", &request) {
        return reply;
    }
    match request["cmd"].as_str() {
        Some("status" | "resume" | "location_set") => value(STATUS),
        Some("locations") => value(LOCATIONS),
        Some("pair_begin") => value(PAIR),
        Some("pair_end") => value(STATUS),
        Some("pause") => value(PAUSE),
        _ => json!({"ok": false, "error": "not_yet"}),
    }
}

fn mesh(dir: &Path, line: &str, on: &AtomicBool, replies: Option<&Path>) -> Value {
    let request: Value = serde_json::from_str(line).unwrap_or_default();
    match request["cmd"].as_str() {
        Some("status") => {}
        Some("exit_on") if request["engine"] == "kernel" => on.store(true, Ordering::Relaxed),
        Some("exit_off") => on.store(false, Ordering::Relaxed),
        Some("exits_use") if request["target"] == "fleet" => {}
        _ => return keep(dir, line),
    }
    if let Some(reply) = given(replies, "mesh_", &request) {
        return reply;
    }
    let mut reply = value(MESH);
    if on.load(Ordering::Relaxed) {
        reply["data"]["exit"] = json!({"on": true, "engine": "kernel", "table": "on"});
        reply["data"]["members"][0]["exit_on"] = json!(true);
    }
    reply
}

fn serve(socket: PathBuf, answer: impl Fn(&str) -> Value) {
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).expect("the socket");
    fs::set_permissions(&socket, Permissions::from_mode(0o600)).unwrap();
    for stream in listener.incoming().flatten() {
        let mut line = String::new();
        if BufReader::new(&stream).read_line(&mut line).is_ok() {
            let _ = writeln!(&stream, "{}", answer(line.trim_end()));
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let after = |name: &str| args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone());
    let dir = PathBuf::from(after("--run-dir").expect("--run-dir"));
    let iface = after("--iface").unwrap_or_else(|| "fvpn0".to_owned());

    let replies = after("--replies").map(PathBuf::from);
    let other = (
        dir.clone(),
        dir.join(format!("{iface}.mesh")),
        replies.clone(),
    );
    thread::spawn(move || {
        let on = Arc::new(AtomicBool::new(false));
        serve(other.1, |line| {
            mesh(&other.0, line, &on, other.2.as_deref())
        });
    });
    serve(dir.join(format!("{iface}.ctl")), |line| {
        ctl(line, replies.as_deref())
    });
}

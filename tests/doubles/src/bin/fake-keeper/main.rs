//! A keeper with no machine under it: it speaks the messages of the real one from
//! `state.json`, so that web, the page and the shell can be built and tested without root. It
//! keeps its documents in memory, edits them as asked and tells every watch what changed.
//!
//! ```text
//! fake-keeper [--state FILE] [--listen ADDR] [--socket PATH] [--refuse CODE]
//!             [MACHINE...] [-- WEB COMMAND...]
//! ```
//! With a command, it starts it on one end of a socketpair, as the keeper starts web, and hands
//! it a listening socket. Without one, it serves the socket it was started with as stdin, if
//! that is one. `--socket` also serves the shell at that path, without a login. `--refuse` makes
//! the next write fail with that code.
//!
//! `MACHINE` is any of `--apps_possible`, `--engine`, `--linked`, `--free`, `--openwrt`,
//! `--host_off`; `--preset`, for a password that has to be replaced at the first login;
//! `--changed`, for a `wg0.conf` edited outside; `--confirm_seconds=N`, for a
//! confirm clock other than 60 s; and `--apps=<state>[:<reason>]`, which holds the switch.
//!
//! It takes the tokens `wgr_contract-test-token-not-a-secret` and
//! `wgr_contract-metrics-token-not-a-secret`, the login `rosa` with the password
//! `contract-password`, the two-step code `123456` and the link code `fake-welcome`. A port
//! change of a network is the one change that has to be confirmed, beside a restore.

// An `Err` here is the answer itself; the double has no hot path.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::result_large_err
)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::json;

use wgrest_core::model::Certificate;
use wgrest_core::wire::{Answer, Listen, Message, Reply};
use wgrest_doubles::lock;

mod asks;
mod changes;
mod fake;

use fake::Fake;

/// Reads one connection to its end. `shell` is what comes in on the socket of `--socket`.
fn serve(fake: &Arc<Mutex<Fake>>, stream: &UnixStream, connection: u64, shell: bool) {
    for line in BufReader::new(stream).lines() {
        let Ok(line) = line else { break };
        // Like the keeper: a line that cannot be read ends the talk.
        let Ok(message) = serde_json::from_str::<Message>(&line) else {
            eprintln!("fake-keeper: a line that cannot be read");
            break;
        };
        if !Fake::answer(fake, message, stream, connection, shell) {
            break;
        }
    }
    lock(fake).gone(connection);
}

fn main() {
    let mut state = include_str!("../../../state.json").to_owned();
    let mut listen = "127.0.0.1:8080".to_owned();
    let mut socket = None;
    let mut refuse = None;
    let mut machine = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().expect("a value");
        match arg.as_str() {
            "--" => break,
            "--state" => state = std::fs::read_to_string(value()).expect("the state file"),
            "--listen" => listen = value(),
            "--socket" => socket = Some(value()),
            "--refuse" => refuse = Some(serde_json::from_value(json!(value())).expect("a code")),
            flag => machine.push(flag.trim_start_matches('-').to_owned()),
        }
    }
    let web: Vec<String> = args.collect();
    let fake = Arc::new(Mutex::new(Fake::new(&state, &machine, refuse)));

    let shell = socket.map(|path| {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("the shell's socket");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fake = Arc::clone(&fake);
        thread::spawn(move || {
            // 0 is web's connection.
            for (connection, stream) in (1..).zip(listener.incoming().flatten()) {
                let fake = Arc::clone(&fake);
                thread::spawn(move || serve(&fake, &stream, connection, true));
            }
        })
    });

    let Some((program, rest)) = web.split_first() else {
        let stdin: OwnedFd = std::io::stdin().as_fd().try_clone_to_owned().unwrap();
        let stdin = UnixStream::from(stdin);
        if stdin.peer_addr().is_ok() {
            serve(&fake, &stdin, 0, false);
        } else if let Some(shell) = shell {
            let _ = shell.join();
        }
        return;
    };
    let listener = TcpListener::bind(&listen).expect("listen");
    let (ours, theirs) = UnixStream::pair().unwrap();
    let mut child = Command::new(program)
        .args(rest)
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .spawn()
        .expect("the web command");
    let first = Reply {
        id: 0,
        reply: Answer::Listen(Listen {
            sockets: vec![listener.local_addr().unwrap()],
            names: vec!["vpn.example.net".parse().unwrap()],
            // The one mode that is plain HTTP.
            certificate: Certificate::Off("vpn.example.net".parse().unwrap()),
            inside: lock(&fake).inside(),
            security_notice: false,
        }),
    };
    let mut line = serde_json::to_vec(&first).unwrap();
    line.push(b'\n');
    let sent = wgrest_host::sys::send_with_handles(&ours, &line, &[listener.as_raw_fd()]).unwrap();
    (&ours).write_all(&line[sent..]).unwrap();
    serve(&fake, &ours, 0, false);
    let _ = child.kill();
    let _ = child.wait();
}

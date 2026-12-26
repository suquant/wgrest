//! The contract kept by `fake-keeper`; `crates/host/tests/contract.rs` holds the real keeper to
//! the same list, `cases.json`.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};

use wgrest_doubles::contract;

struct Double {
    child: Child,
    lines: BufReader<UnixStream>,
}

impl Drop for Double {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn the_double_keeps_the_contract() {
    contract(
        |machine| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let child = Command::new(env!("CARGO_BIN_EXE_fake-keeper"))
                .args(machine.iter().map(|m| format!("--{m}")))
                .stdin(Stdio::from(OwnedFd::from(theirs)))
                .spawn()
                .unwrap();
            let mut double = Double {
                child,
                lines: BufReader::new(ours),
            };
            move |message: &str| {
                if !message.is_empty() {
                    writeln!(double.lines.get_mut(), "{message}").unwrap();
                }
                let mut reply = String::new();
                double.lines.read_line(&mut reply).unwrap();
                reply
            }
        },
        false,
        || "123456".to_owned(),
    );
}

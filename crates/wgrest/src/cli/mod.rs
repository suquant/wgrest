//! The verbs. `keep`, `web` and `up` run the program's own parts; every other one asks the
//! keeper over its socket and prints a sentence.

use std::io::{self, BufRead, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use wgrest_host::keeper::{Keeper, KeeperParts, WEB_ROOT, WEB_USER};
use wgrest_host::{keeper, sys};

mod device;
mod exit;
mod init;
mod network;
mod other;
#[cfg(not(feature = "tls"))]
mod package;
mod shell;
#[cfg(feature = "tls")]
mod uninstall;
#[cfg(feature = "tls")]
mod upgrade;
mod words;

#[cfg(test)]
mod tests;

#[cfg(not(feature = "tls"))]
use package::{uninstall, upgrade};
use shell::{Done, Fail, Shell};

const RUN: &str = "/run/wgrest";
/// The keeper's socket for the shell, root's alone.
const SOCKET: &str = "/run/wgrest/keeper.sock";

const USAGE: &str = "wgrest <verb>
  device  exit  network  check  backup  restore  confirm  apply  down  setup-link  init
  upgrade  uninstall  check-state  about-data  up  keep  web
`wgrest <verb> --help` shows how a verb goes.";

pub fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // These three take no words: with any, `dispatch` says how the verb goes.
    let alone = args.first().filter(|_| args.len() == 1);
    // The two that stay in memory.
    if matches!(alone.map(String::as_str), Some("keep" | "web")) {
        sys::no_huge_pages();
    }
    let result = match alone.map(String::as_str) {
        Some("keep") => keep().map_err(Fail::Said),
        Some("web") => web().map_err(Fail::Said),
        Some("up") => up(),
        _ => {
            let (input, out) = (io::stdin(), io::stdout());
            return dispatch(&args, Path::new(SOCKET), &mut input.lock(), &mut out.lock());
        }
    };
    end(result, &mut io::stderr())
}

/// 0 when done, 1 with a sentence, 2 when the words are wrong.
fn end(result: Done, out: &mut dyn Write) -> ExitCode {
    let (text, code) = match result {
        Ok(()) => return ExitCode::SUCCESS,
        Err(Fail::Said(text)) => (text, ExitCode::FAILURE),
        Err(Fail::Usage(usage)) => (usage.to_owned(), ExitCode::from(2)),
    };
    // Nothing is left to tell anybody if the stream is gone.
    let _ = writeln!(out, "{text}");
    code
}

/// Every verb that only talks: to the keeper at `socket`, and to the person.
fn dispatch(
    args: &[String],
    socket: &Path,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> ExitCode {
    let mut shell = Shell::new(socket, input, out);
    let result = verb(&mut shell, args);
    end(result, shell.out)
}

fn verb(shell: &mut Shell, args: &[String]) -> Done {
    let Some((verb, rest)) = args.split_first() else {
        return Err(Fail::Usage(USAGE));
    };
    if rest.iter().any(|a| a == "--help") {
        let usage = match verb.as_str() {
            "device" => device::USAGE,
            "exit" => exit::USAGE,
            "network" => network::USAGE,
            "down" => network::DOWN_USAGE,
            "apply" => network::APPLY_USAGE,
            "check" => other::CHECK_USAGE,
            "backup" => other::BACKUP_USAGE,
            "restore" => other::RESTORE_USAGE,
            "setup-link" => other::LINK_USAGE,
            "upgrade" => upgrade::USAGE,
            "uninstall" => uninstall::USAGE,
            _ => USAGE,
        };
        return shell.say(usage);
    }
    match verb.as_str() {
        "--version" => shell.say(concat!("wgrest ", env!("CARGO_PKG_VERSION"))),
        "device" => device::run(shell, rest),
        "exit" => exit::run(shell, rest),
        "network" => network::run(shell, rest),
        "down" => network::down(shell, rest),
        "apply" => network::apply(shell, rest),
        "confirm" => network::confirm(shell, rest),
        "check" => other::check(shell, rest),
        "backup" => other::backup(shell, rest),
        "restore" => other::restore(shell, rest),
        "setup-link" => {
            // Right after `docker compose up -d` the keeper is on its way.
            shell.wait_for_keeper(Duration::from_secs(10));
            other::setup_link(shell, rest)
        }
        "about-data" => other::about_data(shell, rest),
        "check-state" => other::check_state(shell, rest),
        "upgrade" => upgrade::run(shell, rest),
        "uninstall" => uninstall::run(shell, rest),
        "init" if rest.is_empty() => {
            if !sys::is_root() {
                return Err(Fail::Said("Run this as root.".to_owned()));
            }
            // A container was started a moment ago, and its own `init` is on the way as well.
            shell::listens(Path::new(SOCKET), Duration::from_secs(20));
            let _alone = sys::lock(&Path::new(RUN).join("init.lock"))?;
            let container = shell.state()?.server.container;
            let env = |name: &str| std::env::var(name).ok();
            let settings = init::read(Path::new(init::SETUP), &env, container)?;
            let here = init::Here::this_machine();
            init::run(shell, &settings, &here)
        }
        "init" => Err(Fail::Usage("wgrest init")),
        _ => Err(Fail::Usage(USAGE)),
    }
}

/// Makes kernel, files and units match the state once.
fn up() -> Done {
    if !sys::is_root() {
        return Err(Fail::Said("up needs root".to_owned()));
    }
    keeper::up(KeeperParts::here()).map_err(|faults| {
        let said: Vec<String> = faults
            .iter()
            .map(|f| words::sentence(f.code, &f.values))
            .collect();
        Fail::Said(said.join("\n"))
    })
}

/// The keeper: root, for ever.
fn keep() -> Result<(), String> {
    if !sys::is_root() {
        return Err("keep needs root".to_owned());
    }
    let said = |e: io::Error| format!("{RUN}: {e}");
    sys::exit_on_term().map_err(said)?;
    std::fs::create_dir_all(RUN).map_err(said)?;
    // Held until the process ends: there is one keeper.
    let _lock = sys::lock(&Path::new(RUN).join("lock")).map_err(said)?;
    Keeper::run(KeeperParts::here())
}

/// The part that strangers reach, on the socket it was started with. Started by root it gives
/// all of it up first, and does not run if it cannot.
fn web() -> Result<(), String> {
    let said = |e: io::Error| format!("web: {e}");
    let socket = io::stdin().as_fd().try_clone_to_owned().map_err(said)?;
    if sys::is_root() {
        let (uid, gid) = keeper::user(WEB_USER).ok_or("web: there is no user wgrest")?;
        sys::confine(Path::new(WEB_ROOT), uid, gid).map_err(said)?;
    }
    wgrest_web::run(UnixStream::from(socket), sys::receive_with_handles)
        .map_err(|code| format!("web: {code}"))
}

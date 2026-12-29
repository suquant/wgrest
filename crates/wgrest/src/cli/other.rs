//! `check`, `backup`, `restore`, `setup-link`, `about-data` and `check-state`.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;

use wgrest_core::code::{Code, Values};
use wgrest_core::model::{Certificate, Reachable, Secret};
use wgrest_core::wire::{
    Answer, BackupAsk, CheckAsk, CheckResult, Do, Document, Read, RestoreAsk, ServerDoc, StateDoc,
    WrittenObject,
};
use wgrest_host::{sys, upgrade};

use super::shell::{Args, Done, Fail, Shell};
use super::words;

pub const CHECK_USAGE: &str = "wgrest check [<device>] [--bundle]";
pub const BACKUP_USAGE: &str = "wgrest backup [--out <file>] [--plain]";
pub const RESTORE_USAGE: &str = "wgrest restore <file> [--yes]";
pub const LINK_USAGE: &str = "wgrest setup-link [--admin <name>]";

/// What `about-data` prints: what is kept, where and how long.
pub const ABOUT_DATA: &str = "\
What this server stores, where, and how long:

  The server's private key, the devices' public keys, shared keys, tunnel addresses, access, DNS
      on disk, root only, until removed
  Device name, person, note, end date
      on disk, root only, until removed; all but the name optional
  Admin names, password hashes, two-step secrets, token hashes
      on disk, root only, until removed
  Change log: time, admin, action, device id
      on disk, root only, 90 days, at most 1,000 lines
  Open setup links: hash of the link, device, end time
      on disk, root only, until used or 24 h
  Exit files; the ForestVPN device identity while the exit or the app switch is on
      on disk, root only, until both are removed
  How many app devices use this server now
      in memory only
  Traffic history, last-seen times, current source addresses
      in memory only, 24 h or until restart; a source address only while the device is connected

Never stored or logged: device private keys, source addresses, sites visited, DNS questions
(wgrest runs no resolver), anything about who reads a setup link, names or addresses of app
devices. The addresses of logins to the dashboard, wrong ones too, are in memory only.

A seized disk shows that this was a VPN server, the names you typed, public keys, end dates,
90 days of admin actions and the server key. If ForestVPN was linked, it also gives use of that
account. It does not show who connected, from where, when, or what they opened. The hosting
company can watch the server's traffic: a single server is not anonymity.";

pub fn about_data(shell: &mut Shell, rest: &[String]) -> Done {
    if !rest.is_empty() {
        return Err(Fail::Usage("wgrest about-data"));
    }
    shell.say(ABOUT_DATA)
}

pub fn check(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--bundle"], CHECK_USAGE)?;
    if args.has("--bundle") {
        return match shell.doc(Read::Report)? {
            Document::Report(text) => shell.say(text),
            _ => Err(Code::KeeperAway.into()),
        };
    }
    let device = match args.words.as_slice() {
        [] => None,
        [name] => Some(super::device::id(shell, name)?),
        _ => return Err(Fail::Usage(CHECK_USAGE)),
    };
    let Answer::Check(mut check) = shell.ask(Do::Check(CheckAsk { device }))? else {
        return Err(Code::KeeperAway.into());
    };
    // Progress is in the live document; the keeper ends every step in time.
    for _ in 0..120 {
        if !check.running {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
        check = shell.live()?.check.map(Box::new).unwrap_or(check);
    }
    let mut broken = false;
    for step in &check.steps {
        let name = serde_json::to_value(step.step).unwrap_or_default();
        let name = name.as_str().unwrap_or_default().replace('_', " ");
        let result = match &step.result {
            CheckResult::Running => "still running".to_owned(),
            CheckResult::Fine { .. } => "fine".to_owned(),
            CheckResult::Broken { code, values } => {
                broken = true;
                words::sentence(*code, values)
            }
            CheckResult::Warn { code, values } => words::sentence(*code, values),
            CheckResult::NotTested => "not tested".to_owned(),
            CheckResult::NotReached => "not reached".to_owned(),
        };
        shell.say(format_args!("{name}: {result}"))?;
    }
    // The page's own address is no step of a device's way, and nobody can read it on the page.
    if let Some(words) = page_unopened(&shell.state()?.server) {
        broken = true;
        shell.say(format_args!("page: {words}"))?;
    }
    if broken {
        return Err(Fail::Said("The check found a fault.".to_owned()));
    }
    Ok(())
}

/// A kernel without IPv6 opens nothing for one IPv6 address. It is no fault of the live document:
/// one that 3.1.1 did not show would make `wgrest upgrade` put 3.1.1 back.
// ponytail: the state does not say `Web = off`; with all of this and that, the check still says it.
fn page_unopened(server: &ServerDoc) -> Option<String> {
    let listen: SocketAddr = server.listen.parse().ok()?;
    // Plain HTTP and "VPN only" listen on other addresses than this one.
    let used = !matches!(server.certificate, Certificate::Off(_))
        && server.reachable == Reachable::Anywhere;
    let port = listen.port();
    (server.no_ipv6 && used && listen.is_ipv6() && !listen.ip().is_unspecified()).then(|| {
        format!(
            "This machine's kernel has no IPv6, and the page is set to listen on an IPv6 address \
             only, so it does not open. Change the Listen line in wgrest.conf to an IPv4 address of \
             this machine, as 192.0.2.1:{port}, or to [::]:{port} for all of them."
        )
    })
}

pub fn backup(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--out", "--plain"], BACKUP_USAGE)?;
    if !args.words.is_empty() {
        return Err(Fail::Usage(BACKUP_USAGE));
    }
    let passphrase = if args.has("--plain") {
        None
    } else {
        // To the error stream: the backup itself may go to the output.
        eprintln!("Passphrase for the backup:");
        Some(shell.secret()?)
    };
    let Answer::Backup(bundle) = shell.ask(Do::Backup(BackupAsk { passphrase }))? else {
        return Err(Code::KeeperAway.into());
    };
    let Some(path) = args.get("--out") else {
        return shell.say(bundle.expose());
    };
    // A file of its own: nothing is overwritten, and only root reads it.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bundle.expose().as_bytes())?;
    file.sync_all()?;
    shell.say(format_args!("Saved to {path}."))
}

pub fn restore(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--yes"], RESTORE_USAGE)?;
    let [path] = args.words.as_slice() else {
        return Err(Fail::Usage(RESTORE_USAGE));
    };
    let file = Secret::new(std::fs::read_to_string(path)?);
    eprintln!("Passphrase of the backup, empty for a plain one:");
    let passphrase = Some(shell.secret()?).filter(|p| !p.expose().is_empty());
    let written = shell.write(Do::Restore(RestoreAsk {
        passphrase,
        file,
        confirm_now: args.has("--yes"),
    }))?;
    if let Some(WrittenObject::Restored {
        devices, left_out, ..
    }) = &written.object
    {
        for command in left_out {
            shell.say(format_args!("Left out: {}", words::clean(command)))?;
        }
        shell.say(format_args!("Restored. Devices: {devices}."))?;
    }
    Ok(())
}

/// Where the dashboard is, as a link starts.
pub fn base_url(server: &ServerDoc) -> String {
    if let Certificate::Off(name) | Certificate::Proxy { name, .. } = &server.certificate {
        return format!("https://{name}");
    }
    let host = match &server.address {
        Some(address) => address.to_string(),
        None => "<the address you typed for ssh>".to_owned(),
    };
    let host = match host.parse() {
        Ok(IpAddr::V6(six)) => format!("[{six}]"),
        _ => host,
    };
    // The build for a router has no HTTPS.
    let scheme = if server.openwrt { "http" } else { "https" };
    match server.listen.rsplit_once(':') {
        Some((_, "443")) | None => format!("{scheme}://{host}"),
        Some((_, port)) => format!("{scheme}://{host}:{port}"),
    }
}

/// An address that nobody outside its own network reaches.
fn private(address: &str) -> bool {
    match address.parse() {
        Ok(IpAddr::V4(four)) => {
            let [a, b, ..] = four.octets();
            // 100.64/10 is the shared range of a provider's NAT.
            four.is_private() || four.is_link_local() || (a == 100 && (64..128).contains(&b))
        }
        _ => false,
    }
}

pub fn setup_link(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--admin"], LINK_USAGE)?;
    if !args.words.is_empty() {
        return Err(Fail::Usage(LINK_USAGE));
    }
    let admin = args.read("--admin")?;
    // The general sentence of this code does not say what was not found.
    let named = admin.is_some();
    let written = match shell.write(Do::AdminLink(admin)) {
        Err(Fail::Said(text))
            if named && text == words::sentence(Code::NotFound, &Values::new()) =>
        {
            return Err(Fail::Said("There is no admin of that name.".to_owned()));
        }
        written => written?,
    };
    let Some(WrittenObject::Admin { link, .. }) = &written.object else {
        return Err(Code::KeeperAway.into());
    };
    let state = shell.state()?;
    let server = &state.server;
    shell.say("Open this link to choose a password; it works once and for 24 hours:")?;
    shell.say(format_args!(
        "{}/welcome#{}",
        base_url(server),
        link.expose()
    ))?;
    // Behind a proxy the link names the proxy, and the browser is shown its certificate.
    let behind = matches!(server.certificate, Certificate::Proxy { .. });
    if !behind
        && server
            .address
            .as_ref()
            .is_some_and(|a| private(&a.to_string()))
    {
        shell.say("That address is private: from outside, use the address you typed for ssh.")?;
    }
    if let Some(served) = server.served.as_ref().filter(|_| !behind) {
        shell.say(format_args!(
            "The browser will warn about the server's own certificate. Its fingerprint: {}",
            words::clean(&served.fingerprint)
        ))?;
    }
    without_a_browser(shell, &state)
}

/// The first device from the shell. `device add` refuses without a network or an address;
/// `init` gives both, or says how to. Where there are devices it is not offered: it is not a first
/// one, and its name may be taken.
fn without_a_browser(shell: &mut Shell, state: &StateDoc) -> Done {
    let container = state.server.container;
    let first = state
        .devices
        .is_empty()
        .then(|| words::command(container, "device add phone"));
    if state.server.address.is_none() {
        shell.say("Or without a browser, with your server's address in the first line:")?;
        shell.say(words::give_address(container))?;
    } else if state.networks.is_empty() {
        shell.say("Or without a browser:")?;
        shell.say(words::command(container, "init"))?;
    } else {
        return match first {
            Some(add) => shell.say(format_args!("Or without a browser: {add}")),
            None => Ok(()),
        };
    }
    match first {
        Some(add) => shell.say(add),
        None => Ok(()),
    }
}

/// What this build would change on the running engines; `upgrade` asks it of a new one.
pub fn check_state(shell: &mut Shell, rest: &[String]) -> Done {
    if !rest.is_empty() {
        return Err(Fail::Usage("wgrest check-state"));
    }
    if !sys::is_root() {
        return Err(Fail::Said("Run this as root.".to_owned()));
    }
    let changes = upgrade::check_state().map_err(|r| Fail::from(r.code))?;
    shell.say(changes)
}

//! `wgrest uninstall`: takes wgrest off the server and leaves the WireGuard files. The work is
//! done in a unit of its own, so that a login through the tunnel that drops does not stop it
//! half way.

use std::fs;
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use wgrest_core::code::Code;
use wgrest_core::model::{
    Admission, Bundle, BundleFile, Change, DeviceId, Exit, ExitRef, IfName, StartedBy, State,
    WhenDown, Who,
};
use wgrest_core::wire::{ChangeAsk, Do, ForestVpnAsk};
use wgrest_host::kernel::Kernel;
use wgrest_host::seams::Engine;
use wgrest_host::store_files::FileStore;
use wgrest_host::sys::{self, Pass};
use wgrest_host::{net, netlink, supervise};

use super::shell::{in_unit, listens, Args, Done, Fail, Shell};
use super::words;

pub const USAGE: &str = "wgrest uninstall [--exits-to-direct] [--yes]";
const LOG: &str = "/run/wgrest-uninstall.log";
const LIB: &str = "/usr/local/lib/wgrest";
const UNITS: &str = "/etc/systemd/system";
/// What the installer and an upgrade put there.
const UNIT_FILES: [&str; 6] = [
    "wgrest.service",
    "wgrest-net.service",
    "wgrest-net.timer",
    "wgrest-rescue.service",
    "wgrest-exit.service",
    "wgrest-fv@.service",
];
/// What the keeper notes of the ForestVPN account.
const ACCOUNT: &str = "/var/lib/wgrest/account";

/// What will happen to what the server has.
#[derive(Default)]
struct Plan {
    /// Devices on an exit that blocks: switched off, or they would leave from the server's own
    /// address.
    off: Vec<(DeviceId, String)>,
    /// Devices that will leave from the server's own address.
    moved: Vec<String>,
    /// Files that `wg-quick@` ran before, and whether the network runs now.
    wg_quick: Vec<(IfName, bool)>,
    /// Files that nothing will start.
    by_hand: Vec<IfName>,
    /// Devices that may connect and have an end date, which only wgrest keeps.
    ends: Vec<String>,
    /// The ForestVPN apps of the account use this server.
    apps: bool,
}

fn plan(state: &State, direct: bool) -> Plan {
    let mut plan = Plan {
        apps: state.server.forestvpn_apps,
        ..Plan::default()
    };
    for net in &state.networks {
        for device in &net.devices {
            if device.ends.is_some() && matches!(device.admission, Admission::Active(_)) {
                plan.ends.push(device.name.as_str().to_owned());
            }
            let (Admission::Active(_), ExitRef::Via(id)) = (&device.admission, device.exit) else {
                continue;
            };
            let exit = state.exits.iter().find(|e| e.id() == id);
            let blocks = exit.is_none_or(|e| {
                let (Exit::ForestVpn { when_down, .. } | Exit::File { when_down, .. }) = e;
                *when_down == WhenDown::Block
            });
            if blocks && !direct {
                plan.off
                    .push((device.id.clone(), device.name.as_str().to_owned()));
            } else {
                plan.moved.push(device.name.as_str().to_owned());
            }
        }
        match net.adopted {
            StartedBy::WgQuick => plan.wg_quick.push((net.name.clone(), !net.stopped)),
            StartedBy::Nothing => plan.by_hand.push(net.name.clone()),
        }
    }
    plan
}

/// `SSH_CONNECTION` of this process or of the one that started it, and so on: `sudo` drops it.
fn ssh_connection() -> Option<String> {
    let mut pid = std::process::id().to_string();
    while pid != "0" {
        let of = |what: &str| fs::read(format!("/proc/{pid}/{what}")).ok();
        let environ = String::from_utf8_lossy(&of("environ")?).into_owned();
        let mut said = environ.split('\0');
        if let Some(found) = said.find_map(|v| v.strip_prefix("SSH_CONNECTION=")) {
            return Some(found.to_owned());
        }
        let status = String::from_utf8_lossy(&of("status")?).into_owned();
        let parent = status.lines().find_map(|l| l.strip_prefix("PPid:"))?;
        pid = parent.trim().to_owned();
    }
    None
}

/// How this SSH login is lost for good, if it is: it comes through a network that nothing will
/// start again, or from a device that is switched off. `connection` is `SSH_CONNECTION`.
fn lost(state: &State, plan: &Plan, connection: &str) -> Option<String> {
    let from: IpAddr = connection.split_whitespace().next()?.parse().ok()?;
    let from = from.to_canonical();
    let net = state.networks.iter().find(|n| {
        let mut ranges = std::iter::once(n.address4).chain(n.address6);
        !n.stopped && ranges.any(|r| r.network().contains(from))
    })?;
    if net.adopted == StartedBy::Nothing {
        return Some(format!(
            "This login comes through {}, which goes away and which nothing starts again.",
            net.name
        ));
    }
    let device = net.devices.iter().find(|d| {
        d.address4.map(IpAddr::from) == Some(from) || d.address6.map(IpAddr::from) == Some(from)
    })?;
    plan.off.iter().any(|(id, _)| *id == device.id).then(|| {
        format!(
            "This login comes from {}, which is switched off: it cannot connect again.",
            words::clean(device.name.as_str())
        )
    })
}

/// The networks whose file holds an edit that nobody accepted, which `wg-quick` would run.
fn edited(raw: &Bundle) -> Vec<String> {
    let networks = raw.files.iter().filter_map(|(file, text)| {
        let BundleFile::WireGuard(name) = file else {
            return None;
        };
        let disk = fs::read_to_string(format!("/etc/wireguard/{name}.conf")).ok()?;
        (disk != text.expose()).then(|| name.to_string())
    });
    networks.collect()
}

fn said(text: impl Into<String>) -> Fail {
    Fail::Said(text.into())
}

fn names<'a>(all: impl Iterator<Item = &'a String>) -> String {
    let clean: Vec<String> = all.map(|n| words::clean(n)).collect();
    clean.join(", ")
}

/// Says what will change for devices and asks, if any of them loses its exit.
fn consent(shell: &mut Shell, state: &State, plan: &Plan, yes: bool) -> Done {
    let lost = ssh_connection().and_then(|c| lost(state, plan, &c));
    if let Some(lost) = &lost {
        shell.say(lost)?;
    }
    if !plan.off.is_empty() {
        shell.say(format_args!(
            "Switched off, so that they do not leave from this server's address: {}.",
            names(plan.off.iter().map(|(_, n)| n))
        ))?;
    }
    if !plan.moved.is_empty() {
        shell.say(format_args!(
            "These will leave from this server's own address: {}.",
            names(plan.moved.iter())
        ))?;
    }
    if !plan.ends.is_empty() {
        shell.say(format_args!(
            "Their end dates are kept by wgrest only, so these can go on after them: {}.",
            names(plan.ends.iter())
        ))?;
    }
    if plan.apps {
        shell.say("The ForestVPN apps can no longer use this server.")?;
    }
    shell.say("Connections through the tunnel stop for about a second.")?;
    if yes || (plan.off.is_empty() && plan.moved.is_empty() && lost.is_none()) {
        return Ok(());
    }
    shell.say("Go on? [y/N]")?;
    if matches!(shell.line()?.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err(said("Nothing was changed."))
    }
}

/// A keeper to ask: the one that runs, or one of our own for as long as it is needed.
struct Keeper(Option<Child>);

impl Keeper {
    fn reach(socket: &str) -> Result<Self, Fail> {
        if UnixStream::connect(socket).is_ok() {
            return Ok(Self(None));
        }
        let own = Command::new(std::env::current_exe()?)
            .arg("keep")
            .stdin(Stdio::null())
            .spawn()?;
        let own = Self(Some(own));
        if listens(Path::new(socket), Duration::from_secs(10)) {
            Ok(own)
        } else {
            Err(Code::KeeperAway.into())
        }
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Switches devices off and signs out of ForestVPN, which needs the keeper.
fn let_go(shell: &mut Shell, plan: &Plan) -> Done {
    let account = fs::read_to_string(ACCOUNT).unwrap_or_default();
    let linked = matches!(account.as_str(), "free" | "premium");
    if !linked && plan.off.is_empty() {
        return Ok(());
    }
    let keeper = Keeper::reach(super::SOCKET);
    if keeper.is_err() && !plan.off.is_empty() {
        return Err(said(
            "wgrest does not start, so the devices cannot be switched off. Nothing was removed. \
             With --exits-to-direct they stay on and wgrest goes.",
        ));
    }
    for (id, _) in &plan.off {
        shell.write(Do::Change(ChangeAsk {
            change: Change::Pause(Who::Device(id.clone())),
            confirm_now: true,
        }))?;
    }
    if linked {
        shell.within(Duration::from_secs(10));
        if shell.ask(Do::Forestvpn(ForestVpnAsk::Unlink)).is_ok() {
            shell.say("Signed out of ForestVPN.")?;
        } else {
            shell.say(
                "ForestVPN did not answer, so the sign-out is not done: remove this server \
                 in your ForestVPN account.",
            )?;
        }
    }
    Ok(())
}

fn run_host(program: &str, args: &[&str]) -> bool {
    sys::run(&mut Pass::default(), program, args, b"").is_ok_and(|d| d.status.success())
}

/// Removes the interfaces that hold the key of one of our networks; no other is touched.
fn remove_interfaces(shell: &mut Shell, state: &State) -> Done {
    let kernel = Kernel::new();
    for net in &state.networks {
        let ours = net.key.public().ok();
        let seen = kernel.read(&net.name).ok().flatten();
        if seen.is_some_and(|s| Some(s.key) == ours) && netlink::link_del(&net.name).is_err() {
            shell.say(format_args!("The interface {} is still there.", net.name))?;
        }
    }
    Ok(())
}

/// The work itself. `systemd` is whether units are ours to stop.
fn remove(shell: &mut Shell, state: &State, plan: &Plan, systemd: bool) -> Done {
    let_go(shell, plan)?;
    if systemd {
        // An upgrade on trial would start the service again.
        run_host("systemctl", &["stop", "upgrade-wgrest.service"]);
        // The timer first, or it starts `up` again.
        run_host("systemctl", &["disable", "--now", "wgrest-net.timer"]);
        for unit in [
            "wgrest.service",
            "wgrest-net.service",
            "wgrest-rescue.service",
        ] {
            run_host("systemctl", &["disable", "--now", unit]);
        }
        run_host(
            "systemctl",
            &["stop", "wgrest-fv@*.service", "wgrest-exit.service"],
        );
        if run_host("systemctl", &["is-active", "--quiet", "wgrest.service"]) {
            return Err(said("wgrest.service does not stop. Nothing was removed."));
        }
    }
    // Before the table: what has no interface cannot leak.
    remove_interfaces(shell, state)?;
    if net::clean().is_err() {
        shell.say("Not all rules could be removed; `nft list ruleset` shows what is left.")?;
    }
    // A container has no units: its files stay in the volume.
    for (name, runs) in plan.wg_quick.iter().filter(|_| systemd) {
        let unit = format!("wg-quick@{name}.service");
        // Still `active` from before the file was taken over, so a start would do nothing.
        if supervise::wg_quick(name, true).is_err()
            || (*runs && !run_host("systemctl", &["restart", &unit]))
        {
            shell.say(format_args!(
                "Start it yourself: systemctl enable --now {unit}"
            ))?;
        }
    }
    // Those that were switched on after an earlier uninstall, and are still `active` from then.
    let by_hand = plan.by_hand.iter().filter(|name| {
        let unit = format!("wg-quick@{name}.service");
        systemd
            && (!run_host("systemctl", &["is-enabled", "--quiet", &unit])
                || !run_host("systemctl", &["restart", &unit]))
    });
    let by_hand: Vec<_> = by_hand.collect();
    if systemd {
        remove_files(shell)?;
    }
    shell.say("wgrest is removed. Kept: /etc/wireguard and /etc/wgrest.")?;
    for name in by_hand {
        shell.say(format_args!(
            "To run {name} without wgrest: systemctl enable --now wg-quick@{name}"
        ))?;
    }
    shell.say("Forwarding stays on until the next reboot.")
}

/// Why a file with an edit that nobody took over stops the uninstall, and what to do.
fn changed_outside(name: &str, container: bool) -> String {
    let first = if container {
        // The keeper was stopped for this, and takes the edit over when it starts.
        "To keep the change: docker compose start, then stop it and run this again. If not, put \
         the file right first."
            .to_owned()
    } else {
        format!("First run: wgrest apply {name}, or wgrest apply {name} --undo.")
    };
    format!(
        "The file of {name} was changed outside wgrest, and what is in it would run from now on. \
         {first} Nothing was removed."
    )
}

/// The units, the data, the user and the program that the installer made. The program goes last,
/// so that a run which is cut can be done again; if it is gone, the installer goes on from there.
fn remove_files(shell: &mut Shell) -> Done {
    let _ = fs::write(Path::new(LIB).join("unfinished"), "");
    for unit in UNIT_FILES {
        let _ = fs::remove_file(Path::new(UNITS).join(unit));
    }
    for drop_in in fs::read_dir("/run/systemd/system").into_iter().flatten() {
        let drop_in = drop_in?;
        if drop_in.file_name().to_string_lossy().starts_with("wgrest-") {
            let _ = fs::remove_dir_all(drop_in.path());
        }
    }
    run_host("systemctl", &["daemon-reload"]);
    if !run_host("userdel", &["wgrest"]) {
        shell.say("The user wgrest is still there.")?;
    }
    for folder in ["/var/lib/wgrest", "/run/wgrest"] {
        remove_folder(shell, Path::new(folder))?;
    }
    let _ = fs::remove_file("/usr/local/bin/wgrest");
    remove_folder(shell, &Path::new(LIB).join("bin"))?;
    remove_folder(shell, Path::new(LIB))
}

fn remove_folder(shell: &mut Shell, folder: &Path) -> Done {
    match fs::remove_dir_all(folder) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            shell.say(format_args!("{} is still there: {e}.", folder.display()))
        }
        _ => Ok(()),
    }
}

pub fn run(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--exits-to-direct", "--yes", "--now"], USAGE)?;
    if !args.words.is_empty() {
        return Err(Fail::Usage(USAGE));
    }
    if !sys::is_root() {
        return Err(said("Run this as root."));
    }
    if Path::new("/etc/openwrt_release").exists() {
        return Err(said("On a router remove the package wgrest."));
    }
    let systemd = Path::new("/run/systemd/system").is_dir();
    let container = ["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|p| Path::new(p).exists());
    if !Path::new(LIB).is_dir() && !container {
        return Err(said(
            "wgrest was not put here by its installer, so nothing is removed.",
        ));
    }
    // In a container the units of the machine are not ours.
    let systemd = systemd && Path::new(LIB).is_dir();
    if !systemd && UnixStream::connect(super::SOCKET).is_ok() {
        return Err(said(
            "Stop the container first: docker compose stop, then \
             docker compose run --rm wgrest uninstall.",
        ));
    }
    let loaded = FileStore::default()
        .peek()
        .map_err(|e| Fail::from(e.code()))?;
    if let [name, ..] = edited(&loaded.raw).as_slice() {
        return Err(said(changed_outside(name, container)));
    }
    let state = loaded.state;
    let direct = args.has("--exits-to-direct");
    let plan = plan(&state, direct);
    if args.has("--now") || !systemd {
        if !args.has("--now") {
            consent(shell, &state, &plan, args.has("--yes"))?;
        }
        return remove(shell, &state, &plan, systemd);
    }
    consent(shell, &state, &plan, args.has("--yes"))?;
    let program = std::env::current_exe()?;
    let args = ["uninstall", "--now", "--exits-to-direct"];
    let args = args.get(..if direct { 3 } else { 2 }).unwrap_or(&args);
    if in_unit(shell, "remove-wgrest", LOG, &program, args)? {
        Ok(())
    } else {
        Err(said("The uninstall did not finish; see the lines above."))
    }
}

#[cfg(test)]
mod tests;

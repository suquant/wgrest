//! Who runs the engine: systemd with the two units of `packaging/systemd`, or the keeper's own
//! children in a container. And the engine file, and `wg-quick@`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use wgrest_core::change::route_allowed;
use wgrest_core::code::{Code, Value, Values};
use wgrest_core::model::{Admission, IfName, Network};
use wgrest_core::tunnel::{base64_key, IpNet};
use wgrest_core::wire::{Facts, Fault, Kind, Step};

use crate::seams::{Supervisor, Unit, UnitName};
use crate::sys::{self, Pass};

fn fault(code: Code, reason: &str) -> Fault {
    let mut values = Values::new();
    if !reason.is_empty() {
        let reason: String = reason.trim().chars().take(200).collect();
        values.insert("reason".to_owned(), Value::Text(reason));
    }
    Fault {
        step: Step::Link,
        network: None,
        code,
        values,
        kind: Kind::NotReady,
    }
}

/// A unit that has run for this long is sound: the longest pause between two of its starts.
const SOUND: Duration = Duration::from_secs(60);

/// Runs `systemctl`; how it ended and what it said.
fn systemctl(program: &str, args: &[&str]) -> Result<sys::Output, Fault> {
    sys::run(&mut Pass::default(), program, args, b"").map_err(|_| fault(Code::NotApplied, program))
}

fn done(program: &str, args: &[&str]) -> Result<(), Fault> {
    if systemctl(program, args)?.status.success() {
        Ok(())
    } else {
        Err(fault(Code::NotApplied, &args.join(" ")))
    }
}

/// An argument that a unit file takes as one word, with nothing to expand.
fn plain(word: &str) -> bool {
    word != ";"
        && !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_graphic() && !"\"'\\%$".contains(c))
}

/// Units of systemd. The unit files hold the sandbox; what runs in it is a drop-in under `/run`.
#[derive(Debug)]
pub struct Systemd {
    units: PathBuf,
    systemctl: String,
    uptime: PathBuf,
}

impl Default for Systemd {
    fn default() -> Self {
        Self {
            units: "/run/systemd/system".into(),
            systemctl: "systemctl".to_owned(),
            uptime: "/proc/uptime".into(),
        }
    }
}

/// What systemd says of a unit.
#[derive(PartialEq, Eq)]
enum Is {
    Up,
    /// Starting, or between two starts: systemd starts it again by itself.
    Coming,
    Down,
}

impl Systemd {
    fn is(&self, name: &str) -> Result<Is, Fault> {
        let out = systemctl(&self.systemctl, &["is-active", name])?;
        match out.status.code() {
            Some(0) => Ok(Is::Up),
            // Not active, and not known. Any other code: systemd was not asked at all.
            Some(3) if out.stdout.starts_with(b"activating") => Ok(Is::Coming),
            Some(3 | 4) => Ok(Is::Down),
            _ => Err(fault(Code::NotApplied, name)),
        }
    }

    /// systemd makes the pause longer with every restart and never shorter. A unit that has been
    /// sound for a while gets the short one again, so that it is back at once if it ends.
    fn forget_restarts(&self, name: &str) -> Result<(), Fault> {
        let shown = [
            "show",
            "-p",
            "NRestarts",
            "-p",
            "ActiveEnterTimestampMonotonic",
            name,
        ];
        let out = systemctl(&self.systemctl, &shown)?;
        let text = String::from_utf8_lossy(&out.stdout);
        let number = |key: &str| {
            let value = text.lines().find_map(|line| line.strip_prefix(key));
            value.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
        };
        if number("NRestarts=") == 0 {
            return Ok(());
        }
        let since = Duration::from_micros(number("ActiveEnterTimestampMonotonic="));
        let uptime = fs::read_to_string(&self.uptime).unwrap_or_default();
        let up = uptime.split(['.', ' ']).next().and_then(|s| s.parse().ok());
        if Duration::from_secs(up.unwrap_or(0)).saturating_sub(since) < SOUND {
            return Ok(());
        }
        done(&self.systemctl, &["reset-failed", name])
    }
}

impl Supervisor for Systemd {
    fn ensure(&self, unit: &Unit) -> Result<(), Fault> {
        let program = unit.program.to_str().unwrap_or_default();
        if program.is_empty() {
            return Err(fault(Code::EngineMissing, ""));
        }
        if !plain(program) || !unit.args.iter().all(|a| plain(a)) {
            return Err(fault(Code::NotApplied, "argument"));
        }
        let name = unit.name.to_string();
        let text = format!(
            "[Service]\nExecStart=\nExecStart={program} {}\n",
            unit.args.join(" ")
        );
        let folder = self.units.join(format!("{name}.d"));
        // What systemd was last told to run; it reads only the files that end in `.conf`.
        let applied = folder.join("applied");
        if fs::read_to_string(&applied).is_ok_and(|old| old == text) {
            return match self.is(&name)? {
                Is::Up => self.forget_restarts(&name),
                // A start from here would pass over its pause.
                Is::Coming => Ok(()),
                Is::Down => done(&self.systemctl, &["start", "--no-block", &name]),
            };
        }
        let failed = |e: std::io::Error| fault(Code::NotApplied, &e.to_string());
        // Emptied first and written last, so that a run that is cut is done again from the start.
        fs::create_dir_all(&folder)
            .and_then(|()| fs::write(&applied, ""))
            .and_then(|()| fs::write(folder.join("exec.conf"), &text))
            .map_err(failed)?;
        done(&self.systemctl, &["daemon-reload"])?;
        done(&self.systemctl, &["restart", "--no-block", &name])?;
        fs::write(applied, text).map_err(failed)
    }

    fn stop(&self, name: UnitName) -> Result<(), Fault> {
        let stopped = done(&self.systemctl, &["stop", &name.to_string()]);
        // A unit that systemd does not know is one that does not run.
        if stopped.is_err() && !self.running(name)? {
            return Ok(());
        }
        stopped
    }

    fn running(&self, name: UnitName) -> Result<bool, Fault> {
        Ok(self.is(&name.to_string())? != Is::Down)
    }
}

/// The processes that `Child` waits for.
static CHILDREN: Mutex<Vec<u32>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Children of the keeper, in a container. There is no sandbox here.
#[derive(Debug, Default)]
pub struct Child {
    running: Mutex<HashMap<UnitName, Run>>,
}

/// A unit that is to run.
#[derive(Debug)]
struct Run {
    /// None once it has ended and was collected.
    process: Option<std::process::Child>,
    unit: Unit,
    started: Instant,
    /// How many starts before this one ended early.
    early: u32,
}

impl Run {
    fn lives(&mut self) -> bool {
        if !self.process.as_mut().is_some_and(alive) {
            self.process = None;
        }
        self.process.is_some()
    }
}

/// Whether it still runs; one that ended is collected.
fn alive(child: &mut std::process::Child) -> bool {
    if matches!(child.try_wait(), Ok(None)) {
        return true;
    }
    lock(&CHILDREN).retain(|pid| *pid != child.id());
    false
}

/// Asks it to end, so that the engine takes its rules away, and kills it after 5 s.
fn end(mut child: std::process::Child) {
    let _ = sys::terminate(&mut child);
    let deadline = Instant::now() + Duration::from_secs(5);
    while alive(&mut child) {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
        }
        thread::sleep(Duration::from_millis(20));
    }
}

impl Child {
    /// `ensure` at `now`. One that ends early is started again after 1, 2, 4 ... 60 s.
    fn ensure_at(&self, unit: &Unit, now: Instant) -> Result<(), Fault> {
        if unit.program.as_os_str().is_empty() {
            return Err(fault(Code::EngineMissing, ""));
        }
        let mut running = lock(&self.running);
        let mut early = 0;
        if let Some(mut was) = running.remove(&unit.name) {
            let lives = was.lives();
            if &was.unit == unit {
                let ran = now.saturating_duration_since(was.started);
                let pause = Duration::from_secs(1 << was.early.min(6)).min(SOUND);
                if lives || ran < pause {
                    running.insert(unit.name.clone(), was);
                    return Ok(());
                }
                // More than the longest pause, or the next start would count as early too.
                if ran < 2 * SOUND {
                    early = was.early.saturating_add(1);
                }
            } else if let Some(child) = was.process {
                end(child);
            }
        }
        // Held over the start, so that the new child is never taken for an orphan.
        let mut ours = lock(&CHILDREN);
        let child = sys::huge_pages_as_found(&mut Command::new(&unit.program))
            .args(&unit.args)
            // As under systemd: what the keeper was started with is not the engine's to know.
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| fault(Code::NotApplied, &e.to_string()))?;
        ours.push(child.id());
        let run = Run {
            process: Some(child),
            unit: unit.clone(),
            started: now,
            early,
        };
        running.insert(unit.name.clone(), run);
        Ok(())
    }
}

impl Supervisor for Child {
    fn ensure(&self, unit: &Unit) -> Result<(), Fault> {
        self.ensure_at(unit, Instant::now())
    }

    fn stop(&self, name: UnitName) -> Result<(), Fault> {
        if let Some(mut run) = lock(&self.running).remove(&name) {
            if run.lives() {
                if let Some(child) = run.process {
                    end(child);
                }
            }
        }
        Ok(())
    }

    // Also one that waits for its next start, as under systemd and procd.
    fn running(&self, name: UnitName) -> Result<bool, Fault> {
        Ok(lock(&self.running).get_mut(&name).map(Run::lives).is_some())
    }
}

/// The numbers of the processes that `Child` started and waits for itself: what
/// `sys::collect_orphans` has to leave alone.
pub fn children() -> Vec<u32> {
    lock(&CHILDREN).clone()
}

/// Switches `wg-quick@<net>` on or off at boot, without stopping it.
pub fn wg_quick(net: &IfName, on: bool) -> Result<(), Fault> {
    let verb = if on { "enable" } else { "disable" };
    done("systemctl", &[verb, &format!("wg-quick@{net}.service")])
}

/// Where the routine writes the engine file of a network.
pub fn engine_file(net: &IfName) -> PathBuf {
    format!("/run/wgrest/fv/{net}.conf").into()
}

/// The unit of `fv run` for one network on fvpnq.
pub fn network_unit(net: &IfName) -> Unit {
    let file = engine_file(net).display().to_string();
    Unit {
        name: UnitName::Network(net.clone()),
        program: crate::install::program(),
        args: ["run", "--iface", net.as_str(), "--config", &file]
            .map(str::to_owned)
            .into(),
    }
}

/// The text of the engine file that `fv run` starts with: the admitted devices, never a command,
/// a resolver or a table. The routine then keeps the engine as it should be over its socket.
pub fn render(network: &Network, facts: &Facts) -> Result<String, Fault> {
    let mut out = String::from(
        "# Written by wgrest before the engine starts; changes are lost.\n[Interface]\n",
    );
    // Writing to a `String` cannot fail.
    let _ = writeln!(out, "PrivateKey = {}", base64_key(network.key.expose()));
    let _ = writeln!(out, "ListenPort = {}", network.port);
    out.push_str("Obfuscation = auto\nPostQuantum = respond\nAdvertisedPorts = off\n");
    for device in &network.devices {
        let Admission::Active(key) = &device.admission else {
            continue;
        };
        let mut allowed: Vec<String> = Vec::new();
        allowed.extend(device.address4.map(|a| format!("{a}/32")));
        allowed.extend(device.address6.map(|a| format!("{a}/128")));
        // The engine makes routes of what it is given, so a range that gets none is left out.
        let routed =
            |range: &&IpNet| network.routes && route_allowed(**range, network.name.as_str(), facts);
        allowed.extend(
            device
                .site_lan
                .iter()
                .filter(routed)
                .map(ToString::to_string),
        );
        if allowed.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n[Peer]\nPublicKey = {}", key.public);
        if let Some(shared) = &key.shared {
            let _ = writeln!(out, "PresharedKey = {}", base64_key(shared.expose()));
        }
        // A name that does not resolve would keep the engine from starting at all.
        let endpoint = device.endpoint.as_deref();
        if let Some(e) = endpoint.and_then(|e| e.parse::<SocketAddr>().ok()) {
            let _ = writeln!(out, "Endpoint = {e}");
        }
        let _ = writeln!(out, "AllowedIPs = {}", allowed.join(", "));
        if device.keepalive != 0 {
            let _ = writeln!(out, "PersistentKeepalive = {}", device.keepalive);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod lab;
#[cfg(test)]
mod tests;

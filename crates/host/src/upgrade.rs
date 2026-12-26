//! A new build takes the place of the running one: it shows first that it reads the state as the
//! running one does, then it is watched, and the old one comes back if it does not work.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read as _, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wgrest_core::code::{Code, Value};
use wgrest_core::diff::{diff, tunnel};
use wgrest_core::model::{DeviceId, EngineKind, Refusal, State};
use wgrest_core::tunnel::{Now, Op};
use wgrest_core::wire::{Answer, DeviceState, Document, Live, Reply, Step, Upgrade, MAX_LINE};

use crate::kernel::Kernel;
use crate::seams::Engine;
use crate::store_files::FileStore;
use crate::sys::{self, Pass};
use crate::text::TextSocket;

/// How long the new keeper has to show that it works.
const TRIAL: Duration = Duration::from_secs(90);

/// Where an upgrade finds what it works on.
#[derive(Debug)]
pub struct Paths {
    /// The shell's socket of the keeper.
    pub socket: PathBuf,
    /// The binary that the service runs.
    pub installed: PathBuf,
    /// The copy of the one before, which is there only while a new one is on trial.
    pub previous: PathBuf,
    /// Where the outcome is written for the page.
    pub record: PathBuf,
}

impl Paths {
    /// The places of an installation by our script.
    pub fn here() -> Self {
        Self {
            socket: "/run/wgrest/keeper.sock".into(),
            installed: "/usr/local/lib/wgrest/bin/wgrest".into(),
            previous: "/usr/local/lib/wgrest/bin/prev/wgrest".into(),
            record: "/var/lib/wgrest/upgrade.json".into(),
        }
    }
}

/// What the running build showed before it was replaced.
#[derive(Debug)]
pub struct Before {
    version: String,
    faults: BTreeSet<String>,
    /// The devices that were Online and moved bytes both ways.
    moving: Vec<DeviceId>,
}

/// What `state` would have the engines do, without sending; empty is nothing.
pub fn compare(
    state: &State,
    kernel: &dyn Engine,
    text: &dyn Engine,
    now: Now,
) -> Result<String, Refusal> {
    let mut out = String::new();
    for net in state.networks.iter().filter(|n| !n.stopped) {
        let engine = match net.engine {
            EngineKind::Wireguard => kernel,
            EngineKind::Fvpnq => text,
        };
        let seen = engine.read(&net.name).map_err(|f| Refusal::from(f.code))?;
        let Some(seen) = seen else {
            // Writing to a `String` cannot fail.
            let _ = writeln!(out, "{}: the interface is not there", net.name);
            continue;
        };
        let ops = diff(&tunnel(net), &seen, now);
        if ops.is_empty() {
            continue;
        }
        let count = |wanted: fn(&Op) -> bool| ops.iter().filter(|op| wanted(op)).count();
        let put = count(|op| matches!(op, Op::Put(_)));
        let drop = count(|op| matches!(op, Op::Drop(_)));
        let _ = write!(out, "{}: {put} to write, {drop} to remove", net.name);
        if count(|op| matches!(op, Op::Key(_) | Op::Port(_) | Op::Policy(_))) > 0 {
            out.push_str(", and the interface's own settings");
        }
        out.push('\n');
    }
    Ok(out)
}

fn now() -> Now {
    Now {
        wall: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        boot: sys::boot_time().unwrap_or_default(),
    }
}

/// What this build would do to the running engines; empty is nothing. It reads the files and the
/// engines and writes neither.
pub fn check_state() -> Result<String, Refusal> {
    let loaded = FileStore::default()
        .peek()
        .map_err(|e| Refusal::from(e.code()))?;
    if let Some(broken) = loaded.broken.first() {
        return Err(broken.code.into());
    }
    let text = TextSocket::new(Path::new("/var/run/forestvpn"));
    compare(
        &loaded.state,
        Arc::new(Kernel::new()).as_ref(),
        &text,
        now(),
    )
}

/// One message on the shell's socket, as root sends it.
fn ask(socket: &Path, act: serde_json::Value) -> Option<Answer> {
    let mut line = serde_json::to_vec(&serde_json::json!({"id": 1, "do": act})).ok()?;
    line.push(b'\n');
    let mut stream = UnixStream::connect(socket).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .ok()?;
    stream.write_all(&line).ok()?;
    let mut reply = String::new();
    BufReader::new(stream)
        .take(MAX_LINE as u64)
        .read_line(&mut reply)
        .ok()?;
    Some(Reply::read(reply.as_bytes()).ok()?.reply)
}

fn version(socket: &Path) -> Option<String> {
    match ask(socket, "hello".into())? {
        Answer::Hello(hello) => Some(hello.version),
        _ => None,
    }
}

fn live(socket: &Path) -> Option<Live> {
    match ask(socket, serde_json::json!({"read": "live"}))? {
        Answer::Doc(Document::Live(live)) => Some(*live),
        _ => None,
    }
}

fn faults(live: &Live) -> BTreeSet<String> {
    let all = live.faults.iter();
    all.map(|f| format!("{:?} {:?} {}", f.step, f.network, f.code))
        .collect()
}

/// Looks at the running keeper before it is replaced.
pub fn before(socket: &Path) -> Result<Before, Refusal> {
    let away = || Refusal::from(Code::KeeperAway);
    let version = version(socket).ok_or_else(away)?;
    let live = live(socket).ok_or_else(away)?;
    let moving = live
        .devices
        .iter()
        .filter(|(_, d)| d.state == DeviceState::Online && d.down > 0 && d.up > 0)
        .map(|(id, _)| id.clone())
        .collect();
    Ok(Before {
        version,
        faults: faults(&live),
        moving,
    })
}

/// Whether the new keeper works within the time: it answers with its version, both locks read
/// back, it has no new fault, and each device that moved bytes before has sent and received
/// since. All of that for a ninth of the time on end, or a build that ends after its first answer
/// would be kept.
fn works(socket: &Path, before: &Before, new: &str, time: Duration) -> bool {
    let end = Instant::now() + time;
    let (mut down, mut up) = (BTreeSet::new(), BTreeSet::new());
    let mut since: Option<Instant> = None;
    loop {
        let mut fine = false;
        let seen = version(socket)
            .filter(|v| v == new)
            .and_then(|_| live(socket));
        if let Some(live) = seen {
            for (id, device) in &live.devices {
                if device.down > 0 {
                    down.insert(id.clone());
                }
                if device.up > 0 {
                    up.insert(id.clone());
                }
            }
            let locks =
                |f: &wgrest_core::wire::FaultDoc| matches!(f.step, Step::Guard | Step::Policy);
            let sound = !live.faults.iter().any(locks) && faults(&live).is_subset(&before.faults);
            let moved = before
                .moving
                .iter()
                .all(|id| down.contains(id) && up.contains(id));
            fine = sound && moved;
        }
        if !fine {
            since = None;
        } else if since.get_or_insert_with(Instant::now).elapsed() >= time / 9 {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        thread::sleep(Duration::from_millis(100).min(time));
    }
}

fn refused() -> Refusal {
    not_applied("upgrade")
}

/// A refusal whose sentence names the step.
pub(crate) fn not_applied(step: &str) -> Refusal {
    let mut refusal = Refusal::from(Code::NotApplied);
    let step = Value::Text(step.to_owned());
    refusal.values.insert("step".to_owned(), step);
    refusal
}

/// Renames the old binary over the new one, so that there is always a whole one.
fn put_back(paths: &Paths) -> std::io::Result<()> {
    fs::rename(&paths.previous, &paths.installed)?;
    let folder = paths.installed.parent().unwrap_or(Path::new("/"));
    fs::File::open(folder)?.sync_all()
}

fn restart() -> Result<(), Refusal> {
    let args = ["restart", "--no-block", "wgrest.service"];
    let done = sys::run(&mut Pass::default(), "systemctl", &args, b"").map_err(|_| refused())?;
    if done.status.success() {
        Ok(())
    } else {
        Err(refused())
    }
}

/// Puts the previous binary back and starts it.
pub fn go_back(paths: &Paths) -> Result<(), Refusal> {
    put_back(paths).map_err(|_| refused())?;
    restart()
}

fn watch_for(
    paths: &Paths,
    before: &Before,
    new: &str,
    time: Duration,
    restart: &dyn Fn() -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let kept = works(&paths.socket, before, new, time);
    let outcome = Upgrade {
        from: before.version.clone(),
        to: new.to_owned(),
        kept,
        at: now().wall,
    };
    // For the page; the outcome stands whether it can be written or not.
    if let Ok(bytes) = serde_json::to_vec(&outcome) {
        if let Err(e) = fs::write(&paths.record, bytes) {
            eprintln!("upgrade: {e}");
        }
    }
    if kept {
        fs::remove_file(&paths.previous).map_err(|_| refused())
    } else {
        put_back(paths).map_err(|_| refused())?;
        restart()?;
        Err(refused())
    }
}

/// Watches the new keeper of the release `version` for 90 s, after the new binary has its place,
/// the old one is in `previous` and the service was restarted. `Ok` keeps the new one; an error
/// says that the old one is back.
pub fn watch(paths: &Paths, before: &Before, version: &str) -> Result<(), Refusal> {
    watch_for(paths, before, version, TRIAL, &restart)
}

#[cfg(test)]
mod tests;

//! ForestVPN's engine and its two sockets: `fv up --ctl` for the exit and the account, and the one of
//! `--mesh` for the ForestVPN apps. One JSON line each way. Nothing that was asked or answered
//! is logged.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;
use wgrest_core::code::{self, Code};
use wgrest_core::model::{Location, Refusal, Secret};
use wgrest_core::wire::{EngineState, ExitStatus, LocationDoc, Pair, RefusedChange, Tier};
use zeroize::Zeroizing;

use crate::seams::{Unit, UnitName};
use crate::upgrade::not_applied;

mod mesh;

pub use mesh::{apps_step, AppsCall, AppsSeen, Member};

/// Where `fv up` has the socket of `--ctl`, with the one of `--mesh` beside it. It knows no other
/// place: `--run-dir` moves its files, not its sockets.
const CTL: &str = "/run/forestvpn/fvpn0.ctl";
/// The longest reply that is read.
const REPLY: usize = 1 << 20;
/// How long a question may take that is answered from memory, and one that calls ForestVPN.
const QUICK: Duration = Duration::from_secs(5);
const SLOW: Duration = Duration::from_secs(60);

/// A client of the engine's sockets.
#[derive(Debug)]
pub struct Client {
    /// The socket of `--ctl`; the one of `--mesh` is beside it.
    pub socket: PathBuf,
    /// Where the forwarding settings are.
    pub proc: PathBuf,
    /// Instead of the usual time limits; the tests' own.
    pub wait: Option<Duration>,
    memory: Mutex<mesh::Memory>,
}

/// Why a socket gave no reply.
enum NoReply {
    /// Nobody listens: the engine does not run.
    Absent,
    /// It hangs, or what it said is not a reply.
    Silent,
}

#[derive(Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    data: Value,
}

fn reply(bytes: &[u8]) -> Option<Reply> {
    serde_json::from_slice(bytes).ok()
}

/// Writes one line and reads one, never longer than `wait` and never more than 1 MiB.
fn ask(socket: &Path, line: &str, wait: Duration) -> Result<Reply, NoReply> {
    let deadline = Instant::now() + wait;
    let mut stream = UnixStream::connect(socket).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => NoReply::Absent,
        _ => NoReply::Silent,
    })?;
    let silent = |_: io::Error| NoReply::Silent;
    stream.set_write_timeout(Some(wait)).map_err(silent)?;
    stream.write_all(line.as_bytes()).map_err(silent)?;
    stream.write_all(b"\n").map_err(silent)?;
    // It may hold an account's number or a code.
    let mut got = Zeroizing::new(Vec::new());
    let mut part = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || got.len() > REPLY {
            return Err(NoReply::Silent);
        }
        stream.set_read_timeout(Some(left)).map_err(silent)?;
        let n = stream.read(&mut part).map_err(silent)?;
        let part = part.get(..n).unwrap_or_default();
        got.extend_from_slice(part);
        if n == 0 || part.contains(&b'\n') {
            break;
        }
    }
    reply(&got).ok_or(NoReply::Silent)
}

/// A member of a reply, `null` where there is none.
fn at<'a>(value: &'a Value, path: &str) -> &'a Value {
    value.pointer(path).unwrap_or(&Value::Null)
}

/// A word of the engine's codes, which may be shown and kept.
fn word(value: &Value) -> Option<&str> {
    value.as_str().filter(|w| {
        (1..=64).contains(&w.len())
            && w.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
    })
}

/// A line of text for a person: a name of a city or of this server.
fn text(value: &Value) -> Option<String> {
    let text: String = value
        .as_str()?
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    (!text.is_empty()).then_some(text)
}

fn tier(value: &Value) -> Option<Tier> {
    match value.as_str()? {
        "free" => Some(Tier::Free),
        "premium" => Some(Tier::Premium),
        _ => None,
    }
}

fn not_running() -> ExitStatus {
    ExitStatus {
        state: EngineState::NotRunning,
        reason: None,
        until: None,
        tier: None,
        location: None,
        city: None,
        linked: false,
        refused_change: None,
    }
}

fn status_of(data: &Value) -> ExitStatus {
    let state = match at(data, "/state").as_str() {
        Some("connecting") => EngineState::Connecting,
        Some("reconnecting") => EngineState::Reconnecting,
        Some("connected") => EngineState::Connected,
        Some("waiting_network") => EngineState::WaitingNetwork,
        Some("stopped_local") => EngineState::StoppedLocal,
        Some("stopped_refused") => EngineState::StoppedRefused,
        _ => EngineState::Unknown,
    };
    let details = at(data, "/details");
    ExitStatus {
        state,
        reason: word(at(data, "/reason")).map(str::to_owned),
        until: at(details, "/reset_at")
            .as_u64()
            .or(at(details, "/retry_at").as_u64()),
        tier: tier(at(data, "/plan/tier")),
        location: at(data, "/location/chosen")
            .as_str()
            .and_then(|l| l.parse().ok()),
        city: text(at(data, "/location/city")),
        linked: at(data, "/linked").is_object(),
        refused_change: refused_of(at(data, "/refused_change")),
    }
}

/// The change of place that the engine refused. A form we do not know is no error.
fn refused_of(data: &Value) -> Option<RefusedChange> {
    Some(RefusedChange {
        location: at(data, "/location").as_str()?.parse().ok()?,
        code: word(at(data, "/code")).unwrap_or("unknown").to_owned(),
        again: None,
    })
}

fn locations_of(data: &Value) -> Vec<LocationDoc> {
    let rows = at(data, "/locations").as_array().map(Vec::as_slice);
    rows.unwrap_or_default()
        .iter()
        .take(1000)
        .filter(|row| at(row, "/live").as_bool() != Some(false))
        .filter_map(|row| {
            Some(LocationDoc {
                id: at(row, "/id").as_str()?.parse().ok()?,
                city: text(at(row, "/city"))?,
                country: text(at(row, "/country"))?,
                min_tier: tier(at(row, "/min_tier"))?,
                locked: at(row, "/locked").as_bool().unwrap_or(true),
            })
        })
        .collect()
}

/// What the engine refused, in our codes.
fn refusal(error: Option<&str>) -> Refusal {
    let field = |code, field| Refusal {
        code,
        field: Some(field),
        values: code::Values::new(),
    };
    match error {
        Some("cp.seat_limit") => Code::AccountFull.into(),
        Some("cp.quota_exceeded" | "cp.data_cap_reached") => Code::FreeUsedUp.into(),
        // The place is not of this plan, or there is none of this name.
        Some("tier") => field(Code::BadRequest, "location"),
        Some("unknown") => field(Code::NotFound, "location"),
        Some("busy") => Code::Busy.into(),
        // A pairing code is refused without the `cp.` of the other calls.
        Some("cp.unreachable" | "unreachable" | "not_running") => Code::ExitNoAnswer.into(),
        other => {
            let mut refusal = not_applied("forestvpn");
            if let Some(w) = other.and_then(|w| word(&Value::from(w)).map(str::to_owned)) {
                refusal
                    .values
                    .insert("reason".to_owned(), code::Value::Text(w));
            }
            refusal
        }
    }
}

/// 32 hex digits, as they are or in groups: nothing that could leave the JSON string it goes into.
fn account_number(text: &str) -> bool {
    text.len() <= 64
        && text.bytes().filter(u8::is_ascii_hexdigit).count() == 32
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b' ')
}

impl Client {
    /// A client of the socket at `socket`, with the mesh socket beside it.
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            proc: "/proc/sys".into(),
            wait: None,
            memory: Mutex::default(),
        }
    }

    /// A client of the engine that wgrest runs.
    pub fn here() -> Self {
        Self::new(CTL)
    }

    /// One request of `--ctl`; its data.
    fn call(&self, line: &str, wait: Duration) -> Result<Value, Refusal> {
        let reply = ask(&self.socket, line, self.wait.unwrap_or(wait))
            .map_err(|_| Refusal::from(Code::ExitNoAnswer))?;
        if reply.ok {
            Ok(reply.data)
        } else {
            Err(refusal(reply.error.as_deref()))
        }
    }

    /// What the engine says of itself.
    pub fn status(&self) -> Result<ExitStatus, Refusal> {
        let wait = self.wait.unwrap_or(QUICK);
        match ask(&self.socket, r#"{"cmd":"status"}"#, wait) {
            Ok(reply) if reply.ok => Ok(status_of(&reply.data)),
            Ok(reply) if reply.error.as_deref() == Some("not_running") => Ok(not_running()),
            Ok(reply) => Err(refusal(reply.error.as_deref())),
            Err(NoReply::Absent) => Ok(not_running()),
            Err(NoReply::Silent) => Err(Code::ExitNoAnswer.into()),
        }
    }

    /// The places of the catalogue, those that are not for this plan marked.
    pub fn locations(&self) -> Result<Vec<LocationDoc>, Refusal> {
        Ok(locations_of(&self.call(r#"{"cmd":"locations"}"#, QUICK)?))
    }

    /// Changes the place. It may spend a Free connection, so without `spend` nothing is asked.
    /// A caller that knows the plan is not Free passes true.
    pub fn set_location(&self, place: &Location, spend: bool) -> Result<(), Refusal> {
        if !spend {
            return Err(Code::FreeConnectionCost.into());
        }
        // A `Location` is lower case letters, digits and dashes.
        let line = format!(r#"{{"cmd":"location_set","loc":"{place}"}}"#);
        self.call(&line, SLOW).map(drop)
    }

    /// Starts pairing: the code, the address to open and when the code ends.
    pub fn pair(&self) -> Result<Pair, Refusal> {
        let data = self.call(r#"{"cmd":"pair_begin"}"#, SLOW)?;
        let code = at(&data, "/code")
            .as_str()
            .filter(|c| {
                (1..=32).contains(&c.len())
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            .ok_or(Code::ExitNoAnswer)?;
        let until = at(&data, "/expires_at")
            .as_u64()
            .filter(|t| *t > 0)
            .unwrap_or_else(|| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                now.as_secs() + 600
            });
        Ok(Pair {
            code: Secret::new(code.to_owned()),
            open: format!("https://fvpn.net/add#{code}"),
            until,
        })
    }

    /// Gives up pairing.
    pub fn pair_end(&self) -> Result<(), Refusal> {
        self.call(r#"{"cmd":"pair_end"}"#, SLOW).map(drop)
    }

    /// Links with an account number, which is forgotten after the call. A full account is said
    /// so; no other device of it is ever released.
    pub fn link(&self, account: &Secret) -> Result<(), Refusal> {
        let number = account.expose();
        if !account_number(number) {
            return Err(Refusal {
                code: Code::BadRequest,
                field: Some("account"),
                values: code::Values::new(),
            });
        }
        let line = |cmd: &str| Zeroizing::new(format!(r#"{{"cmd":"{cmd}","account":"{number}"}}"#));
        let preview = self.call(&line("link_preview"), SLOW)?;
        if at(&preview, "/seat_required").as_bool() == Some(true) {
            return Err(Code::AccountFull.into());
        }
        if at(&preview, "/outcome") == "already_linked" {
            return Ok(());
        }
        self.call(&line("link_commit"), SLOW).map(drop)
    }

    /// Signs out; on no account already is done.
    pub fn unlink(&self) -> Result<(), Refusal> {
        let reply = ask(
            &self.socket,
            r#"{"cmd":"signout"}"#,
            self.wait.unwrap_or(SLOW),
        )
        .map_err(|_| Refusal::from(Code::ExitNoAnswer))?;
        match reply.error.as_deref() {
            _ if reply.ok => Ok(()),
            Some("not_linked") => Ok(()),
            other => Err(refusal(other)),
        }
    }
}

/// What the fuzzer feeds: every reader of a reply, over the same bytes.
#[doc(hidden)]
pub fn read_replies(bytes: &[u8]) {
    if let Some(reply) = reply(bytes) {
        status_of(&reply.data);
        locations_of(&reply.data);
        mesh::seen_of(&reply.data);
        refusal(reply.error.as_deref());
    }
}

/// Where the identity of this server lies: the `--state` of our own unit, and nothing else.
pub const STATE: &str = "/var/lib/wgrest/fvpn";

/// Deletes the identity in `folder`, if our unit can have made it: a link there is somebody's
/// own arrangement, and neither it nor what it leads to is touched. Links inside are not
/// followed.
pub fn forget_identity(folder: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(folder) {
        Ok(there) if there.is_dir() => std::fs::remove_dir_all(folder),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The unit of `fv up`; `apps` adds `--mesh` and nothing else. The program is empty while no
/// engine is installed.
pub fn unit(apps: bool) -> Unit {
    let mut args: Vec<String> = [
        "up",
        "--iface",
        "fvpn0",
        "--state",
        STATE,
        "--run-dir",
        "/run/wgrest/fvpn",
        "--ctl",
        "--pair",
        "on-demand",
        "--fail-closed",
        "--http-port",
        "0",
        "--platform",
        "linux",
        // The place stands in our file. A phone of the account must not move it: the next run would
        // move it back, and each move can use up a free connection.
        "--remote-location",
        "off",
    ]
    .map(str::to_owned)
    .into();
    if apps {
        args.push("--mesh".to_owned());
    }
    Unit {
        name: UnitName::Exit,
        program: crate::install::program(),
        args,
    }
}

/// Whether this machine can be an exit for the apps: only two builds of the engine hold that
/// part, on OpenWrt ForestVPN's own package does it, and the host may have turned exits off.
pub fn apps_possible(arch: &str, openwrt: bool, host_off: bool) -> bool {
    matches!(arch, "x86_64" | "aarch64") && !openwrt && !host_off
}

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

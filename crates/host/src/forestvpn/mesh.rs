//! "Use this server from the ForestVPN app": what the mesh socket says, the next request, and
//! the word for the page. Of the account's devices only this server's own row is ever read.

use std::fs;
use std::sync::{MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use wgrest_core::code::Code;
use wgrest_core::tunnel::Now;
use wgrest_core::wire::{AppsLive, AppsState, EngineState, FirewallFound};

use super::{ask, at, text, Client, NoReply, Reply, QUICK, SLOW};
use crate::sys::{self, Pass};

/// How long it may connect before that is called no answer.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long a row without the exit, or settings the system rejects, may stand.
const SETTLE: Duration = Duration::from_secs(30);
/// How often a full account is asked again.
const AGAIN: Duration = Duration::from_secs(300);
/// How soon the accepts are put back again. Each time that they did not stay so long doubles it,
/// up to `AGAIN`.
const REPAIR: Duration = Duration::from_secs(10);
/// The settings that `exit_off` may take back.
const FORWARDING: [&str; 2] = ["net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"];

/// Where this server stands in the account's device network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Member {
    /// The mesh is off.
    Off,
    /// Not known yet, or a word this build does not know.
    #[default]
    Connecting,
    /// Waits to be allowed in the app.
    Pending,
    /// In.
    Admitted,
    /// Refused in the app.
    Refused,
    /// Removed in the app.
    Removed,
}

/// What the `.mesh` socket said, as far as wgrest keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppsSeen {
    /// The socket answered.
    pub reached: bool,
    /// This server's place.
    pub state: Member,
    /// The map of the account is current.
    pub sync: bool,
    /// The engine has its exit switched on.
    pub exit_on: bool,
    /// Its exit would send as the server itself; it stays so until the switch is off.
    pub netstack: bool,
    /// The system rejects its settings.
    pub rejected: bool,
    /// Its settings stand.
    pub table_on: bool,
    /// An exit of the account is chosen for this server.
    pub exit_mode: bool,
    /// The account lists this server as an exit.
    pub listed: bool,
    /// The account's own devices that use it now.
    pub using: u16,
    /// This server's own name in the app.
    pub name: Option<String>,
    /// From 0.39 on: the account's devices are told what they could open on this server.
    pub tells: bool,
    /// The `--ctl` socket says there is no account.
    pub unlinked: bool,
    /// The account had no room, and it is time to ask again.
    pub again: bool,
    /// The engine's own accepts are gone, and it is time to put them back.
    pub repair: bool,
}

impl AppsSeen {
    /// What holds once the engine has done a request.
    pub fn apply(&mut self, call: AppsCall) {
        match call {
            AppsCall::Status => {}
            AppsCall::ExitOn => {
                self.exit_on = true;
                self.again = false;
            }
            AppsCall::ExitOff => {
                self.exit_on = false;
                self.again = false;
                self.repair = false;
            }
            AppsCall::UseFleet => self.exit_mode = false,
            AppsCall::TellNothing => self.tells = false,
        }
    }
}

/// One of the five requests of the `.mesh` socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppsCall {
    /// `status`.
    Status,
    /// `exit_on` with the kernel engine.
    ExitOn,
    /// `exit_off`.
    ExitOff,
    /// `exits_use` with `fleet`: this server never uses an exit of its own.
    UseFleet,
    /// `service_edit` with `off`: the guard lets no app device open anything on the server itself,
    /// so the app must not offer it.
    TellNothing,
}

impl AppsCall {
    fn line(self) -> &'static str {
        match self {
            Self::Status => r#"{"cmd":"status"}"#,
            Self::ExitOn => r#"{"cmd":"exit_on","engine":"kernel"}"#,
            Self::ExitOff => r#"{"cmd":"exit_off"}"#,
            Self::UseFleet => r#"{"cmd":"exits_use","target":"fleet"}"#,
            Self::TellNothing => r#"{"cmd":"service_edit","edit":{"op":"off"}}"#,
        }
    }
}

/// The next request, if one is due.
pub fn apps_step(seen: &AppsSeen, wanted: bool) -> Option<AppsCall> {
    if !seen.reached {
        return None;
    }
    if !wanted || seen.netstack {
        return seen.exit_on.then_some(AppsCall::ExitOff);
    }
    // Nothing is switched by itself for a server that was refused or removed.
    if seen.unlinked || matches!(seen.state, Member::Refused | Member::Removed) {
        return None;
    }
    if seen.exit_mode {
        Some(AppsCall::UseFleet)
    } else if !seen.exit_on {
        Some(AppsCall::ExitOn)
    } else if seen.repair {
        Some(AppsCall::ExitOff)
    } else if seen.again {
        Some(AppsCall::ExitOn)
    } else {
        seen.tells.then_some(AppsCall::TellNothing)
    }
}

/// What has to be remembered from one reading to the next; times are since boot.
#[derive(Debug, Default)]
pub(super) struct Memory {
    /// Since when it connects, and the wall clock then.
    quiet: Option<(Duration, u64)>,
    unlisted: Option<Duration>,
    rejected: Option<Duration>,
    netstack: bool,
    asked_on: Option<Duration>,
    repaired: Option<Duration>,
    /// How many repairs there were since the accepts were last seen to stay.
    repairs: u32,
    #[cfg(test)]
    seen: AppsSeen,
}

impl Memory {
    /// Whether the engine's accepts are to be put back now.
    fn repair(&mut self, now: Now, missing: impl FnOnce() -> bool) -> bool {
        if !due(self.repaired, REPAIR, now) {
            return false;
        }
        if !missing() {
            self.repairs = 0;
            return false;
        }
        let wait = REPAIR * (1 << self.repairs.saturating_sub(1).min(5));
        let now_due = due(self.repaired, wait.min(AGAIN), now);
        self.repairs += u32::from(now_due);
        now_due
    }
}

/// Only this server's own row is read from the list of members; the rest is dropped with the
/// reply.
pub(super) fn seen_of(data: &Value) -> AppsSeen {
    let own = at(data, "/members")
        .as_array()
        .and_then(|all| all.iter().find(|m| at(m, "/is_self") == true));
    let own = own.unwrap_or(&Value::Null);
    let exit = at(data, "/exit");
    AppsSeen {
        reached: true,
        state: match at(data, "/state").as_str() {
            Some("off") => Member::Off,
            Some("pending") => Member::Pending,
            Some("admitted") => Member::Admitted,
            Some("refused") => Member::Refused,
            Some("removed") => Member::Removed,
            _ => Member::Connecting,
        },
        sync: at(data, "/sync") == true,
        exit_on: at(exit, "/on") == true,
        netstack: at(exit, "/engine") == "netstack",
        rejected: at(exit, "/table") == "ne.settings_rejected",
        table_on: at(exit, "/table") == "on",
        exit_mode: at(data, "/settings_mode") == "exit",
        listed: at(own, "/exit_on") == true,
        using: at(own, "/using_now")
            .as_u64()
            .and_then(|n| n.try_into().ok())
            .unwrap_or(0),
        name: text(at(own, "/name")),
        tells: at(own, "/services").as_str().is_some_and(|s| s != "off"),
        ..AppsSeen::default()
    }
}

/// Starts or stops a timer and gives its age.
fn aged(since: &mut Option<Duration>, holds: bool, now: Now) -> Duration {
    if !holds {
        *since = None;
        return Duration::ZERO;
    }
    now.boot.saturating_sub(*since.get_or_insert(now.boot))
}

fn due(last: Option<Duration>, every: Duration, now: Now) -> bool {
    last.is_none_or(|t| now.boot.saturating_sub(t) >= every)
}

/// Whether nothing lets the app devices through: the engine's own accepts, which it does not put
/// back, are gone, and wgrest has none of its own there. The engine has them in `DOCKER-USER`,
/// else in a `FORWARD` that drops, else nowhere. A list that cannot be read is not one that lost
/// them.
fn accepts_missing(found: &[FirewallFound]) -> bool {
    let puts = |f: &FirewallFound| matches!(f, FirewallFound::Docker { .. } | FirewallFound::Ufw);
    if !found.iter().any(puts) {
        return false;
    }
    let mut pass = Pass::default();
    ["iptables", "ip6tables"].iter().any(|program| {
        // The error is whether there is no such chain; one with a rule in nftables' own words is
        // there and cannot be read.
        let mut list = |chain| {
            let out = sys::run(&mut pass, program, &["-S", chain], b"").map_err(|_| false)?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).contains("No chain"))
            }
        };
        let rules = match list("DOCKER-USER") {
            Err(true) => (list("FORWARD").ok()).filter(|r| r.contains("-P FORWARD DROP\n")),
            rules => rules.ok(),
        };
        rules.is_some_and(|rules| {
            !rules.lines().any(|l| {
                let tagged = l.contains("fvpn_exitnat") || l.contains("--comment wgrest ");
                tagged && l.contains(" fvpn0 ")
            })
        })
    })
}

/// The word for the page.
fn judge(seen: &AppsSeen, memory: &mut Memory, now: Now) -> AppsLive {
    let admitted = seen.reached && seen.sync && seen.state == Member::Admitted && seen.exit_on;
    let unlisted = aged(&mut memory.unlisted, admitted && !seen.listed, now);
    let rejected = aged(&mut memory.rejected, admitted && seen.rejected, now);
    let (state, reason) = if seen.unlinked || (seen.reached && seen.state == Member::Removed) {
        (AppsState::Unlinked, None)
    } else if seen.netstack || rejected >= SETTLE {
        (AppsState::Refused, Some(Code::NotPossibleHere))
    } else if seen.reached && seen.state == Member::Refused {
        (AppsState::Refused, Some(Code::RefusedInApp))
    } else if seen.reached && seen.sync && seen.state == Member::Pending {
        (AppsState::Waiting, None)
    } else if unlisted >= SETTLE {
        (AppsState::Refused, Some(Code::ExitLimit))
    } else if admitted && seen.listed && seen.table_on && !seen.rejected {
        (AppsState::On, None)
    } else {
        (AppsState::Connecting, None)
    };
    let mut live = AppsLive {
        state,
        reason,
        using: if state == AppsState::On {
            seen.using
        } else {
            0
        },
        since: None,
        name: seen.name.clone(),
    };
    if state != AppsState::Connecting {
        memory.quiet = None;
    } else {
        let (since, wall) = *memory.quiet.get_or_insert((now.boot, now.wall));
        if now.boot.saturating_sub(since) >= PATIENCE {
            live.state = AppsState::NoAnswer;
            live.since = Some(wall);
        }
    }
    live
}

impl Client {
    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ask_mesh(&self, call: AppsCall, wait: Duration) -> Result<Reply, NoReply> {
        let socket = self.socket.with_extension("mesh");
        ask(&socket, call.line(), self.wait.unwrap_or(wait))
    }

    fn read_mesh(&self) -> AppsSeen {
        match self.ask_mesh(AppsCall::Status, QUICK) {
            Ok(reply) if reply.ok => seen_of(&reply.data),
            _ => AppsSeen::default(),
        }
    }

    fn observe(&self, memory: &mut Memory, now: Now) -> (AppsSeen, AppsLive) {
        let mut seen = self.read_mesh();
        memory.netstack |= seen.netstack;
        seen.netstack = memory.netstack;
        // While it starts it does not know its account yet, which is not "no account".
        let starting = |s: EngineState| {
            use EngineState::{Connecting, NotRunning, WaitingNetwork};
            matches!(s, NotRunning | Connecting | WaitingNetwork)
        };
        seen.unlinked = self.status().is_ok_and(|s| !starting(s.state) && !s.linked);
        let live = judge(&seen, memory, now);
        seen.again = live.reason == Some(Code::ExitLimit) && due(memory.asked_on, AGAIN, now);
        #[cfg(test)]
        {
            memory.seen = seen.clone();
        }
        (seen, live)
    }

    /// One request; `exit_off` must not leave the machine forwarding less than before.
    fn send(&self, call: AppsCall) -> bool {
        let before: Vec<_> = if call == AppsCall::ExitOff {
            FORWARDING
                .iter()
                .map(|name| self.proc.join(name))
                .filter(|path| fs::read_to_string(path).is_ok_and(|v| v.trim() == "1"))
                .collect()
        } else {
            Vec::new()
        };
        let done = self.ask_mesh(call, SLOW).is_ok_and(|reply| reply.ok);
        for path in before {
            if fs::read_to_string(&path).is_ok_and(|v| v.trim() != "1") {
                // Read again by the routine, which says so if it did not take.
                let _ = fs::write(path, "1");
            }
        }
        done
    }

    /// The state of the app switch, without changing anything.
    pub fn apps_status(&self, now: Now) -> AppsLive {
        self.observe(&mut self.memory(), now).1
    }

    /// The keeper's one call: reads, and sends what is due. With the switch off it only takes
    /// the exit back, and forgets what it remembered.
    pub fn apps_tick(&self, wanted: bool, found: &[FirewallFound], now: Now) -> AppsLive {
        let mut memory = self.memory();
        let (mut seen, live) = self.observe(&mut memory, now);
        if wanted && seen.exit_on && seen.state == Member::Admitted {
            seen.repair = memory.repair(now, || accepts_missing(found));
        }
        // At most one of each request.
        for _ in 0..4 {
            let Some(call) = apps_step(&seen, wanted) else {
                break;
            };
            if call == AppsCall::ExitOn {
                memory.asked_on = Some(now.boot);
            }
            if call == AppsCall::ExitOff && seen.repair {
                memory.repaired = Some(now.boot);
            }
            if !self.send(call) {
                break;
            }
            seen.apply(call);
        }
        if !wanted {
            *memory = Memory::default();
        }
        live
    }

    #[cfg(test)]
    pub(super) fn apps_seen(&self) -> AppsSeen {
        self.memory().seen.clone()
    }
}

#[cfg(test)]
mod tests;

//! The exits as they run: the providers' interfaces, the unit of `fv up`, the question that
//! says whether an exit works, what devices do while it does not, and the ForestVPN account.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::model::{
    Admission, EngineKind, Exit, ExitId, ExitRef, IfName, Refusal, State, WhenDown,
};
use wgrest_core::netplan::{exit_interface, exit_resolver};
use wgrest_core::tunnel::{Now, Op, Peer, PublicKey, Seen, Tunnel};
use wgrest_core::wire::{
    AppsLive, EngineState, ExitReading, ExitState, ExitStatus, ExitTarget, Facts, Fault, Kind,
    Pair, Probe, Step,
};

use super::account::Account;
use super::{Job, Keeper};
use crate::forestvpn;
use crate::net::Wake;
use crate::seams::{Engine, UnitName};

/// How often an exit that somebody uses is asked.
const PROBE: Duration = Duration::from_secs(15);
/// How long an exit has to answer before its devices go back to it.
const BACK: Duration = Duration::from_secs(60);
/// The unit stays this long after a code or a sign-in, so that either can be used.
pub(super) const HOLD: Duration = Duration::from_secs(600);
/// How often the engine of ForestVPN is read while somebody looks, and while nobody does.
const WATCHED: Duration = Duration::from_secs(2);
const ALONE: Duration = Duration::from_secs(10);
/// How long a new engine has to answer.
pub(super) const TRIAL: Duration = Duration::from_secs(60);
/// A provider's host name is looked up again after this much silence of its server, and not
/// more often.
const LOOKUP: Duration = Duration::from_secs(180);
/// One that was not found is looked up again after this: at boot the keeper is there before the
/// network is.
const AGAIN: Duration = Duration::from_secs(5);
/// Host names that are looked up at once. One file may have 64.
const LOOKUPS: usize = 8;

/// What one exit is known to do.
#[derive(Default)]
struct Asked {
    reading: ExitReading,
    next: Duration,
    asking: bool,
    /// Since when it has answered every time.
    good: Option<Duration>,
}

/// Everything that runs beside the networks.
#[derive(Default)]
pub(super) struct Away {
    exits: BTreeMap<ExitId, Asked>,
    /// The exits whose devices leave directly meanwhile.
    pub(super) fallen: BTreeSet<ExitId>,
    /// What the engine said last.
    pub(super) status: Option<ExitStatus>,
    pub(super) account: Option<Account>,
    pub(super) next: Duration,
    pub(super) reading: bool,
    /// Since when the engine is silent, how often it was started again, and when it may be.
    pub(super) silent: Option<(Duration, u32, Duration)>,
    /// The unit runs with the apps' part, until that part has been taken back.
    pub(super) mesh: bool,
    pub(super) ticking: bool,
    pub(super) apps: Option<AppsLive>,
    pub(super) pair: Option<Pair>,
    pub(super) hold: Duration,
    /// The admin said that the place may be changed.
    pub(super) word: bool,
    pub(super) placing: bool,
    /// A new choice of the admin that the engine has not been asked for.
    pub(super) picked: bool,
    /// The place of the last ask that carried the admin's word, until its refusal is seen.
    pub(super) carried: Option<wgrest_core::model::Location>,
    pub(super) refused: Option<super::account::Refused>,
    /// A new engine has to answer by then, or the old one comes back.
    pub(super) trial: Option<Duration>,
    /// The addresses of providers' host names, and when each was looked up.
    pub(super) names: BTreeMap<String, (Option<SocketAddr>, Duration)>,
    /// Those that are looked up now, and those that are due with the time of the last look.
    pub(super) looking: BTreeSet<String>,
    due: BTreeSet<(Option<Duration>, String)>,
    /// The main table has no default route.
    pub(super) offline: bool,
}

fn exit_fault(code: Code, network: Option<IfName>, kind: Kind) -> Fault {
    Fault {
        step: Step::Exit,
        network,
        code,
        values: Values::new(),
        kind,
    }
}

fn when_down(exit: &Exit) -> WhenDown {
    match exit {
        Exit::File { when_down, .. } | Exit::ForestVpn { when_down, .. } => *when_down,
    }
}

impl Keeper {
    /// Whether the state has the ForestVPN exit.
    fn has_forestvpn_exit(state: &State) -> bool {
        state.exits.iter().any(|e| e.id() == ExitId::ForestVpn)
    }

    /// Whether something wants the unit of `fv up`.
    fn wanted(&self, state: &State) -> bool {
        Self::has_forestvpn_exit(state)
            || state.server.forestvpn_apps
            || self.away.mesh
            || self.away.pair.is_some()
            || self.away.hold > self.now().boot
    }

    /// The state as the machine gets it: without the devices whose date has passed, and with
    /// those of an exit that is down and lets them leave directly on their way.
    pub(super) fn effective(&self, state: &State) -> State {
        let mut state = state.clone();
        // A device past its date is out whatever its file says: it may be that nothing can be
        // written there now.
        if self.clock_ok() {
            let wall = self.now().wall;
            for device in state.networks.iter_mut().flat_map(|n| &mut n.devices) {
                let over = device.ends.filter(|at| *at <= wall);
                if let (Some(since), Admission::Active(key)) = (over, &device.admission) {
                    let key = key.clone();
                    device.admission = Admission::Ended { key, since };
                }
            }
        }
        let direct: Vec<ExitId> = state
            .exits
            .iter()
            .filter(|e| when_down(e) == WhenDown::Direct && self.away.fallen.contains(&e.id()))
            .map(Exit::id)
            .collect();
        for device in state.networks.iter_mut().flat_map(|n| &mut n.devices) {
            if matches!(device.exit, ExitRef::Via(id) if direct.contains(&id)) {
                device.exit = ExitRef::Direct;
            }
        }
        state
    }

    /// Starts and stops the unit of `fv up`.
    pub(super) fn exit_unit(&mut self, state: &State, facts: &Facts, faults: &mut Vec<Fault>) {
        // On a router ForestVPN's own package runs the engine.
        if facts.openwrt {
            return;
        }
        self.away.mesh |= state.server.forestvpn_apps;
        let running = self.parts.supervisor.running(UnitName::Exit) == Ok(true);
        let off = self.parts.machine.host().exits_and_engines_off;
        if !self.wanted(state) || off {
            if off && Self::has_forestvpn_exit(state) {
                faults.push(exit_fault(Code::TurnedOffByHost, None, Kind::NotReady));
            }
            if running {
                if let Err(mut fault) = self.parts.supervisor.stop(UnitName::Exit) {
                    fault.step = Step::Exit;
                    faults.push(fault);
                }
            }
        } else if !self.parts.machine.forestvpn().engine {
            faults.push(exit_fault(Code::EngineMissing, None, Kind::NotReady));
        } else if let Err(mut fault) = self
            .parts
            .supervisor
            .ensure(&forestvpn::unit(self.away.mesh))
        {
            fault.step = Step::Exit;
            faults.push(fault);
        }
    }

    /// Reads where the apps' part stands and sends what is due, in a thread of its own.
    pub(super) fn tick_apps(&mut self) {
        if !self.away.mesh || self.away.ticking {
            return;
        }
        self.away.ticking = true;
        let wanted = self.want.server.forestvpn_apps;
        let (account, now) = (self.parts.forestvpn.clone(), self.now());
        let found = self.parts.machine.facts().unwrap_or_default().firewalls;
        self.spawn(move || Job::Ticked(wanted, account.apps_tick(wanted, &found, now)));
    }

    pub(super) fn ticked(&mut self, wanted: bool, live: AppsLive) {
        self.away.ticking = false;
        if self.want.server.forestvpn_apps {
            self.away.apps = Some(live);
        } else if !wanted {
            // Taken back: the unit goes on without it, and forwarding is looked at again.
            self.away.mesh = false;
            self.away.apps = None;
            self.run_routine();
        }
    }

    /// The tunnel of a provider's file. The port is the one the kernel chose.
    pub(super) fn exit_tunnel(&mut self, exit: &Exit) -> Option<Tunnel> {
        let Exit::File { file, .. } = exit else {
            return None;
        };
        let interface = exit_interface(exit.id()).parse::<IfName>().ok()?;
        let peers = file
            .peers
            .iter()
            .map(|peer| Peer {
                key: peer.public,
                shared: peer.shared.clone(),
                allowed: peer.allowed.clone(),
                endpoint: self.address_of(&peer.endpoint, &interface, peer.public),
                keepalive: peer.keepalive,
            })
            .collect();
        Some(Tunnel {
            key: file.key.clone(),
            port: 0,
            policy: None,
            peers,
        })
    }

    /// Whether the exit's server has shaken hands lately.
    fn heard(&self, interface: &IfName, key: PublicKey) -> bool {
        let seen = self.parts.kernel.read(interface).ok().flatten();
        let mut peers = seen.into_iter().flat_map(|s| s.peers);
        let last = peers.find(|p| p.peer.key == key).and_then(|p| p.handshake);
        last.is_some_and(|at| self.now().wall.saturating_sub(at) <= LOOKUP.as_secs())
    }

    /// The address of `host:port` as far as it is known; a name is looked up in a thread.
    fn address_of(
        &mut self,
        endpoint: &str,
        interface: &IfName,
        key: PublicKey,
    ) -> Option<SocketAddr> {
        if let Ok(address) = endpoint.parse() {
            return Some(address);
        }
        let now = self.now().boot;
        let known = self.away.names.get(endpoint).copied();
        let due = known.is_none_or(|(address, at)| {
            now.saturating_sub(at) >= if address.is_some() { LOOKUP } else { AGAIN }
        });
        if due && (known.is_none() || !self.heard(interface, key)) {
            let last = known.map(|k| k.1);
            self.away.due.insert((last, endpoint.to_owned()));
        }
        known.and_then(|k| k.0)
    }

    /// Looks up the names that are due, a few at a time: first what was never looked up, then
    /// what has waited longest.
    pub(super) fn look_up(&mut self) {
        while self.away.looking.len() < LOOKUPS {
            let Some((_, name)) = self.away.due.pop_first() else {
                return;
            };
            if self.away.looking.insert(name.clone()) {
                let look = self.parts.machine.resolve(name.clone());
                self.spawn(move || Job::Resolved(name, look()));
            }
        }
    }

    pub(super) fn resolved(&mut self, name: String, address: Option<SocketAddr>) {
        self.away.looking.remove(&name);
        self.away.due.retain(|(_, due)| *due != name);
        self.look_up();
        let now = self.now().boot;
        let before = self.away.names.get(&name).and_then(|known| known.0);
        self.away.names.insert(name, (address.or(before), now));
        if address.is_none() || address == before {
            return;
        }
        if self.away.looking.is_empty() {
            self.run_routine();
        } else {
            // One run for all that come together.
            self.woken(Wake::Changed);
        }
    }

    /// Asks each exit in use, reads the engine of ForestVPN, and ends what has had its time.
    pub(super) fn watch_exits(&mut self) {
        let now = self.now();
        if self.away.pair.as_ref().is_some_and(|p| now.wall >= p.until) {
            self.away.pair = None;
            self.away.hold = now.boot + HOLD;
        }
        self.probe_exits(now);
        let over = self.away.trial.take_if(|by| now.boot >= *by);
        if over.is_some_and(|by| !self.engine_works(by.saturating_sub(TRIAL / 3))) {
            eprintln!("the new engine does not answer");
            match self.parts.machine.engine_back() {
                Ok(()) => self.run_routine(),
                Err(e) => eprintln!("engine: {}", e.code),
            }
        }
        if now.boot < self.away.next || self.away.reading || !self.wanted(&self.want) {
            return;
        }
        let wait = if self.watches.is_empty() {
            ALONE
        } else {
            WATCHED
        };
        self.away.next = now.boot + wait;
        self.away.reading = true;
        let account = self.parts.forestvpn.clone();
        self.spawn(move || Job::Status(account.status()));
        self.tick_apps();
    }

    /// Whether all that runs on the closed engine has answered since then. What nothing runs on
    /// cannot be judged, and stays.
    fn engine_works(&self, since: Duration) -> bool {
        let answers = |s: &ExitStatus| s.state != EngineState::NotRunning;
        let exit = !self.wanted(&self.want) || self.away.status.as_ref().is_some_and(answers);
        let nets = self.want.networks.iter();
        let mut nets = nets.filter(|n| !n.stopped && n.engine == EngineKind::Fvpnq);
        exit && nets.all(|n| self.sight.heard_since(&n.name, since))
    }

    fn probe_exits(&mut self, now: Now) {
        let state = &self.want;
        self.away
            .exits
            .retain(|id, _| state.exits.iter().any(|e| e.id() == *id));
        self.away
            .fallen
            .retain(|id| state.exits.iter().any(|e| e.id() == *id));
        let used: Vec<(ExitId, ExitTarget)> = state
            .exits
            .iter()
            .filter(|exit| {
                let via = ExitRef::Via(exit.id());
                state.networks.iter().filter(|n| !n.stopped).any(|n| {
                    n.devices
                        .iter()
                        .any(|d| d.exit == via && matches!(d.admission, Admission::Active(_)))
                })
            })
            .filter_map(|exit| {
                let target = ExitTarget {
                    interface: exit_interface(exit.id()).parse().ok()?,
                    resolver: exit_resolver(state, exit),
                };
                Some((exit.id(), target))
            })
            .collect();
        for (id, target) in used {
            let asked = self.away.exits.entry(id).or_default();
            if asked.asking || now.boot < asked.next {
                continue;
            }
            (asked.asking, asked.next) = (true, now.boot + PROBE);
            let probe = self.parts.machine.probe(target, now);
            self.spawn_in_turn(move || Job::Probed(id, probe()));
        }
    }

    /// Without a way out of its own the server learns nothing about an exit.
    fn offline(&self) -> bool {
        let waits = |s: &ExitStatus| s.state == EngineState::WaitingNetwork;
        self.away.offline || self.away.status.as_ref().is_some_and(waits)
    }

    pub(super) fn probed(&mut self, id: ExitId, probe: Probe) {
        let (now, offline) = (self.now().boot, self.offline());
        let Some(asked) = self.away.exits.get_mut(&id) else {
            return;
        };
        asked.asking = false;
        if probe.took.is_some() {
            asked.reading = ExitReading {
                answered: Some(probe),
                ..ExitReading::default()
            };
            asked.good.get_or_insert(now);
        } else if !offline {
            asked.good = None;
            asked.reading.misses = asked.reading.misses.saturating_add(1);
            asked.reading.silent_since.get_or_insert(probe.at);
        }
        self.fall_back();
    }

    /// Moves the devices of an exit that is down, and moves them back.
    pub(super) fn fall_back(&mut self) {
        let live = self.live();
        let now = self.now().boot;
        let was = self.away.fallen.clone();
        for exit in &self.want.exits {
            let id = exit.id();
            let good = self.away.exits.get(&id).and_then(|a| a.good);
            match live.exits.get(&id) {
                _ if when_down(exit) != WhenDown::Direct => {
                    self.away.fallen.remove(&id);
                }
                Some(
                    ExitState::NoAnswer { .. }
                    | ExitState::UsedUp { .. }
                    | ExitState::Refused { .. },
                ) => {
                    self.away.fallen.insert(id);
                }
                _ if good.is_some_and(|at| now.saturating_sub(at) >= BACK) => {
                    self.away.fallen.remove(&id);
                }
                _ => {}
            }
        }
        if was != self.away.fallen {
            self.run_routine();
        }
    }

    pub(super) fn exit_readings(&self) -> BTreeMap<ExitId, ExitReading> {
        let mut all: BTreeMap<ExitId, ExitReading> = self
            .away
            .exits
            .iter()
            .map(|(id, a)| (*id, a.reading.clone()))
            .collect();
        if Self::has_forestvpn_exit(&self.want) {
            let reading = all.entry(ExitId::ForestVpn).or_default();
            reading.status = self.away.status.clone();
            // A socket that does not answer is no answer at once. Else a hung engine is started
            // again before three questions are missed, and the page never says it was away. But
            // what the exit has answered since then counts: its devices are not to be moved.
            if let Some((since, ..)) = self.away.silent {
                let now = self.now();
                let since = now
                    .wall
                    .saturating_sub(now.boot.saturating_sub(since).as_secs());
                if reading.answered.as_ref().is_none_or(|p| p.at <= since) {
                    reading.misses = reading.misses.max(3);
                    reading.silent_since.get_or_insert(since);
                }
            }
        }
        all
    }

    /// A fault of the engine's unit or interface, with the reason in words of ours.
    pub(super) fn exit_error(fault: Fault, name: &IfName) -> Fault {
        let mut fault = Fault {
            step: Step::Exit,
            network: Some(name.clone()),
            ..fault
        };
        let name = Value::Text(name.to_string());
        fault.values.insert("name".to_owned(), name);
        fault
    }
}

impl Keeper {
    /// Stops the unit of `fv up` for good: the engine or its account goes.
    pub(super) fn stop_exit_unit(&mut self) -> Result<(), Refusal> {
        (self.away.hold, self.away.pair, self.away.mesh) = (Duration::ZERO, None, false);
        self.away.apps = None;
        if self.parts.supervisor.running(UnitName::Exit) == Ok(true) {
            self.parts
                .supervisor
                .stop(UnitName::Exit)
                .map_err(|f| Refusal::from(f.code))?;
        }
        Ok(())
    }
}

/// An exit has no port of its own: the one the kernel picked is no difference.
pub(super) struct AnyPort<'a>(pub &'a dyn Engine);

impl Engine for AnyPort<'_> {
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault> {
        let seen = self.0.read(net)?;
        Ok(seen.map(|seen| Seen { port: 0, ..seen }))
    }

    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        self.0.send(net, ops)
    }
}

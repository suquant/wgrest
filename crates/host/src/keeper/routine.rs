//! The one routine that makes the machine match the state, in the order the locks ask for, and
//! when it runs: at start, at a change, at an event of the kernel and every 30 s.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::diff::tunnel;
use wgrest_core::model::{EngineKind, Exit, IfName, Network, StartedBy, State};
use wgrest_core::netplan::{exit_interface, exit_of_interface, plan, uplink};
use wgrest_core::tunnel::{NetPlan, PublicKey};
use wgrest_core::wire::{Fault, Kind, Standing, Step};

use super::change::network;
use super::exits::AnyPort;
use super::ours::Ours;
use super::Keeper;
use crate::converge::converge;
use crate::net::Wake;
use crate::seams::{Engine, UnitName};
use crate::supervise;

/// A full run at least this often.
const EVERY: Duration = Duration::from_secs(30);
/// Without the kernel's events the timer is all there is.
const BLIND: Duration = Duration::from_secs(5);

/// When the routine ran and what it found.
#[derive(Default)]
pub(super) struct Routine {
    pub standing: Vec<Standing>,
    pub ours: Ours,
    /// Each network as it last was, to shut a removed one until its interface is gone.
    was: BTreeMap<IfName, Network>,
    /// The port that each network had before the one a change gave it.
    left_ports: BTreeMap<IfName, u16>,
    /// Time since boot of the next run, and of the last.
    next: Duration,
    last: Duration,
    backoff: u64,
    blind: bool,
}

impl Routine {
    pub fn faults(&self) -> impl Iterator<Item = &Fault> {
        self.standing.iter().map(|s| &s.fault)
    }

    pub fn has(&self, fault: &Fault) -> bool {
        self.faults()
            .any(|f| (f.step, &f.network, f.code) == (fault.step, &fault.network, fault.code))
    }

    pub fn no_events(&mut self) {
        self.blind = true;
    }
}

fn public(net: &Network) -> Option<PublicKey> {
    net.key.public().ok()
}

/// The interface and key of a provider's file.
pub(super) fn file_exit(exit: &Exit) -> Option<(IfName, PublicKey)> {
    let Exit::File { file, .. } = exit else {
        return None;
    };
    Some((
        exit_interface(exit.id()).parse().ok()?,
        file.key.public().ok()?,
    ))
}

pub(super) fn on(fault: Fault, net: &IfName) -> Fault {
    Fault {
        network: Some(net.clone()),
        ..fault
    }
}

pub(super) fn plain(step: Step, net: &IfName, code: Code, kind: Kind) -> Fault {
    let mut values = Values::new();
    values.insert("network".to_owned(), Value::Text(net.to_string()));
    Fault {
        step,
        network: Some(net.clone()),
        code,
        values,
        kind,
    }
}

impl Keeper {
    /// A device that was reached from another port has roamed to it, and sends there until it
    /// hears from this one: one packet to each, through the tunnel.
    fn call_back(&self, net: &Network) {
        let devices = net.devices.iter().filter(|_| !net.stopped);
        let devices = devices.filter_map(|d| {
            let v6 = d.address6.map(IpAddr::V6);
            d.address4.map(IpAddr::V4).or(v6)
        });
        self.parts.machine.call(&devices.collect::<Vec<_>>());
    }

    /// The same after a change that nobody kept.
    pub(super) fn call_back_after_undo(&self, undone: &State) {
        for net in &self.want.networks {
            if network(undone, &net.name).is_some_and(|n| n.port != net.port) {
                self.call_back(net);
            }
        }
    }

    /// The same for a port that somebody sets back by hand.
    pub(super) fn call_back_if_set_back(&mut self, old: &State, new: &State) {
        for net in &new.networks {
            let was = network(old, &net.name).map(|n| n.port);
            let Some(was) = was.filter(|port| *port != net.port) else {
                continue;
            };
            if self.routine.left_ports.insert(net.name.clone(), was) == Some(net.port) {
                self.call_back(net);
            }
        }
    }

    pub(super) fn engine(&self, kind: EngineKind) -> std::sync::Arc<dyn Engine> {
        match kind {
            EngineKind::Wireguard => self.parts.kernel.clone(),
            EngineKind::Fvpnq => self.parts.text.clone(),
        }
    }

    pub(super) fn woken(&mut self, wake: Wake) {
        let now = self.now().boot;
        // A deleted thing of ours is back at once; events alone cause a run a second at most.
        let at = match wake {
            Wake::Deleted => now,
            Wake::Changed => now.max(self.routine.last + Duration::from_secs(1)),
        };
        self.routine.next = self.routine.next.min(at);
    }

    pub(super) fn run_in_time(&mut self) {
        if self.now().boot >= self.routine.next {
            self.run_routine();
        }
    }

    /// Runs the routine for what shall run now and keeps what it found.
    pub(super) fn run_routine(&mut self) {
        let state = self.want.clone();
        let faults = self.converge_to(&state);
        self.keep_faults(faults);
    }

    /// Keeps the faults of a run, each with the time it was first seen, and says when the next
    /// run is.
    pub(super) fn keep_faults(&mut self, faults: Vec<Fault>) {
        let now = self.now();
        let retry = faults.iter().any(|f| f.kind == Kind::NotReady);
        let routine = &mut self.routine;
        routine.backoff = if retry {
            (routine.backoff * 2).clamp(1, EVERY.as_secs())
        } else {
            0
        };
        let mut wait = if routine.blind { BLIND } else { EVERY };
        if retry {
            wait = wait.min(Duration::from_secs(routine.backoff));
        }
        routine.last = now.boot;
        routine.next = now.boot + wait;
        let was = std::mem::take(&mut routine.standing);
        routine.standing = faults
            .into_iter()
            .map(|fault| {
                let same = |s: &&Standing| {
                    (s.fault.step, &s.fault.network, s.fault.code)
                        == (fault.step, &fault.network, fault.code)
                };
                let since = was.iter().find(same).map_or(now.wall, |s| s.since);
                Standing {
                    retry_at: (fault.kind == Kind::NotReady).then(|| now.wall + wait.as_secs()),
                    fault,
                    since,
                }
            })
            .collect();
    }

    /// Makes kernel, files and units match `state` and says what did not work. A run that stops
    /// half way blocks traffic and never leaks it.
    pub(super) fn converge_to(&mut self, state: &State) -> Vec<Fault> {
        let mut faults = Vec::new();
        let facts = match self.parts.machine.facts() {
            Ok(facts) => facts,
            // Without them nothing can be planned: the locks that stand stay.
            Err(fault) => return vec![fault],
        };
        // What the devices of an exit that is down do is in the state that is planned.
        let mut state = self.effective(state);
        self.shut_removed(&mut state, &mut faults);
        let state = &state;
        self.away.offline = !facts.links.is_empty()
            && !facts
                .routes
                .iter()
                .any(|r| r.table == 254 && r.dest.prefix() == 0);
        let plan = plan(state, &facts);
        let active: Vec<&Network> = state.networks.iter().filter(|n| !n.stopped).collect();

        let foreign = self.strangers(state, &mut faults);
        let is_foreign = |name: &str| foreign.iter().any(|f| f.as_str() == name);
        let without = |links: &dyn Fn(&str) -> bool| NetPlan {
            links: plan
                .links
                .iter()
                .filter(|l| !links(&l.name))
                .cloned()
                .collect(),
            ..plan.clone()
        };

        let machine = |keeper: &Keeper, plan: &NetPlan, step, faults: &mut Vec<Fault>| {
            let done = keeper.parts.machine.apply(plan, step);
            faults.extend(done.as_ref().err().cloned());
            done.is_ok()
        };
        if !machine(self, &plan, Step::Guard, &mut faults) {
            self.cut(state, &foreign, &mut faults);
            return faults;
        }
        machine(self, &plan, Step::Policy, &mut faults);
        let fvpnq = |name: &str| {
            active
                .iter()
                .any(|n| n.name.as_str() == name && n.engine == EngineKind::Fvpnq)
        };
        let own = state.exits.iter().filter_map(file_exit);
        let nets = active
            .iter()
            .filter_map(|n| Some((n.name.clone(), public(n)?)));
        for (name, key) in nets.chain(own).collect::<Vec<_>>() {
            if !foreign.contains(&name) {
                self.claim(&name, key);
            }
        }
        // A foreign one is named here: what is there stays, and an exit's that is not is removed.
        let made = without(&fvpnq);
        machine(self, &made, Step::Link, &mut faults);
        self.units(state, &facts, &foreign, &mut faults);
        let addressed = without(&|name| is_foreign(name));
        machine(self, &addressed, Step::Address, &mut faults);
        for net in &active {
            if foreign.contains(&net.name) {
                continue;
            }
            if self.unheard(&net.name, net.engine) {
                let code = Code::EngineStopped;
                faults.push(plain(Step::Devices, &net.name, code, Kind::NotReady));
                continue;
            }
            if net.adopted == StartedBy::WgQuick {
                faults.extend(self.parts.machine.wg_quick_off(&net.name).err());
            }
            let want = tunnel(net);
            if let Some(fault) = self.waits(net, &want) {
                faults.push(fault);
                faults.extend(self.cut_one(&net.name, net.engine, Some(net)).err());
                continue;
            }
            let engine = self.engine(net.engine);
            let done = converge(engine.as_ref(), &net.name, &want, self.now());
            let fault = done.err().map(|fault| on(fault, &net.name));
            self.repaired(&net.name, fault.as_ref());
            if let (None, Some(key)) = (&fault, public(net)) {
                self.settle(&net.name, key);
            }
            faults.extend(fault);
        }
        for exit in &state.exits {
            let Some((name, key)) = file_exit(exit) else {
                continue;
            };
            if foreign.contains(&name) {
                continue;
            }
            let Some(want) = self.exit_tunnel(exit) else {
                continue;
            };
            let kernel = AnyPort(self.parts.kernel.as_ref());
            match converge(&kernel, &name, &want, self.now()) {
                Ok(()) => self.settle(&name, key),
                Err(fault) => faults.push(Self::exit_error(fault, &name)),
            }
        }
        self.look_up();
        for step in [Step::Routes, Step::OtherFirewalls, Step::Forwarding] {
            machine(self, &plan, step, &mut faults);
        }
        // The sentences of these two name the card the devices leave by.
        if let Some(card) = uplink(&facts) {
            let named = [Code::ForwardingOff, Code::DroppedBy];
            for fault in faults.iter_mut().filter(|f| named.contains(&f.code)) {
                let card = Value::Text(card.to_owned());
                fault.values.insert("uplink".to_owned(), card);
            }
        }
        self.tick_apps();
        faults
    }

    /// A removed network whose interface still stands stays in the plan, stopped and without
    /// devices: otherwise neither lock would hold its devices. One that a keeper before this one
    /// made and that no file knows goes before the locks do.
    fn shut_removed(&mut self, state: &mut State, faults: &mut Vec<Fault>) {
        self.give_back(state);
        let known = |name: &IfName| {
            exit_of_interface(name.as_str()).is_some()
                || self.routine.was.contains_key(name)
                || state.networks.iter().any(|n| &n.name == name)
        };
        let left = self.routine.ours.names().filter(|name| !known(name));
        for name in left.cloned().collect::<Vec<_>>() {
            faults.extend(self.take_away(&name).err());
        }
        for net in &state.networks {
            self.routine.was.insert(net.name.clone(), net.clone());
        }
        let ours = &self.routine.ours;
        self.routine.was.retain(|name, net| {
            let there = state.networks.iter().any(|n| &n.name == name);
            if !there && ours.has(name) {
                let mut shut = net.clone();
                (shut.stopped, shut.devices) = (true, Vec::new());
                state.networks.push(shut);
            }
            there || ours.has(name)
        });
    }

    /// Starts `fv run` for the networks on fvpnq, stops the units that should not run and
    /// removes the interfaces of networks that are stopped or gone.
    fn units(
        &mut self,
        state: &State,
        facts: &wgrest_core::wire::Facts,
        foreign: &[IfName],
        faults: &mut Vec<Fault>,
    ) {
        let active = |name: &IfName| {
            state
                .networks
                .iter()
                .find(|n| &n.name == name && !n.stopped)
        };
        let mut names: Vec<IfName> = self.routine.ours.names().cloned().collect();
        names.extend(state.networks.iter().map(|n| n.name.clone()));
        names.sort();
        names.dedup();
        self.exit_unit(state, facts, faults);
        let exits: Vec<IfName> = state
            .exits
            .iter()
            .filter_map(|e| file_exit(e).map(|x| x.0))
            .collect();
        for name in names {
            // An exit's interface is made and removed by the step of the links.
            if exits.contains(&name) {
                continue;
            }
            let net = active(&name);
            let unit = UnitName::Network(name.clone());
            match net {
                Some(net) if net.engine == EngineKind::Fvpnq && !foreign.contains(&name) => {
                    faults.extend(self.start_engine(net, facts).err().map(|f| on(f, &name)));
                    continue;
                }
                _ => {}
            }
            // The engine file holds the network's private key; no engine will read it now.
            let _ = std::fs::remove_file(self.parts.run.join(format!("fv/{name}.conf")));
            if self.parts.supervisor.running(unit.clone()) == Ok(true) {
                faults.extend(self.parts.supervisor.stop(unit).err().map(|f| on(f, &name)));
            }
            if net.is_some() {
                continue;
            }
            faults.extend(self.take_away(&name).err());
        }
    }

    /// Writes the engine file from the state that is being applied, then starts the unit.
    fn start_engine(
        &mut self,
        net: &Network,
        facts: &wgrest_core::wire::Facts,
    ) -> Result<(), Fault> {
        let stopped = |code| plain(Step::Link, &net.name, code, Kind::NotReady);
        if !self.parts.machine.forestvpn().engine {
            return Err(stopped(Code::EngineMissing));
        }
        let text = supervise::render(net, facts)?;
        let name = format!("fv/{}.conf", net.name);
        if !self.keep_in_run(&name, text.as_bytes()) {
            return Err(stopped(Code::DiskFull));
        }
        self.parts
            .supervisor
            .ensure(&supervise::network_unit(&net.name))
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

//! Which interfaces are ours, also for the keeper that starts after a crash; what may not be
//! written to; and what is taken from an interface when nothing may be added.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use wgrest_core::code::{Code, Value};
use wgrest_core::diff::{diff, tunnel};
use wgrest_core::model::{EngineKind, IfName, Network, Refusal, State};
use wgrest_core::netplan::exit_of_interface;
use wgrest_core::tunnel::{Op, PublicKey, Tunnel};
use wgrest_core::wire::{Facts, Fault, Kind, Step};

use super::routine::{file_exit, on, plain};
use super::Keeper;
use crate::seams::UnitName;

/// So many times in a row the same network is repaired as soon as it is seen to differ, if no
/// longer than `ROW` lies between two of them; after that once in `WAIT`.
const REPAIRS: u32 = 5;
const ROW: Duration = Duration::from_secs(120);
const WAIT: Duration = Duration::from_secs(60);

/// How often an engine had to be told again what it was told before.
struct Repairs {
    want: Tunnel,
    times: u32,
    last: Duration,
    /// Why the last one did not hold, if the engine said so.
    fault: Option<Fault>,
}

#[derive(Default)]
pub(super) struct Ours {
    /// The keys each interface of ours was made with. While it gets another key there are two:
    /// after a crash either may be the one it has.
    keys: BTreeMap<IfName, Vec<PublicKey>>,
    repairs: BTreeMap<IfName, Repairs>,
}

impl Ours {
    pub fn has(&self, name: &IfName) -> bool {
        self.keys.contains_key(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &IfName> {
        self.keys.keys()
    }

    pub fn is(&self, name: &IfName, key: &PublicKey) -> bool {
        self.keys.get(name).is_some_and(|all| all.contains(key))
    }
}

impl Keeper {
    /// What the keeper before this one made.
    pub(super) fn recall_ours(&mut self) {
        let saved = std::fs::read(self.parts.run.join("interfaces"));
        let keys = saved.ok().and_then(|s| serde_json::from_slice(&s).ok());
        self.routine.ours.keys = keys.unwrap_or_default();
    }

    /// Changes the note of what is ours, and writes it if that made a difference.
    fn note_ours(&mut self, change: impl FnOnce(&mut BTreeMap<IfName, Vec<PublicKey>>)) {
        let keys = &mut self.routine.ours.keys;
        let was = keys.clone();
        change(keys);
        if was != *keys {
            // Maps of names and keys: this cannot fail.
            let text = serde_json::to_vec(keys).unwrap_or_default();
            self.keep_in_run("interfaces", &text);
        }
    }

    /// Before an interface gets this key.
    pub(super) fn claim(&mut self, name: &IfName, key: PublicKey) {
        self.note_ours(|all| {
            let keys = all.entry(name.clone()).or_default();
            if !keys.contains(&key) {
                keys.push(key);
            }
        });
    }

    /// Once it has it.
    pub(super) fn settle(&mut self, name: &IfName, key: PublicKey) {
        self.note_ours(|all| {
            all.insert(name.clone(), vec![key]);
        });
    }

    pub(super) fn forget(&mut self, name: &IfName) {
        self.note_ours(|all| {
            all.remove(name);
        });
    }

    /// Whether a network that comes in has the name of something else: of an exit, of a card, or
    /// of another program's interface. The guard would shut that one before anything else is
    /// looked at, and with the name of the card the whole server.
    pub(super) fn names_free(
        &self,
        old: &State,
        new: &State,
        facts: &Facts,
    ) -> Result<(), Refusal> {
        for net in &new.networks {
            let name = net.name.as_str();
            if old.networks.iter().any(|n| n.name == net.name) {
                continue;
            }
            // In the rules of Docker, ufw and firewalld `home+` is every name that starts so.
            let special = name.ends_with('+') || exit_of_interface(name).is_some();
            let there = facts.links.iter().any(|l| l.name == name);
            let stranger = there
                && !self.routine.ours.has(&net.name)
                && match self.parts.kernel.read(&net.name) {
                    Ok(seen) => seen.is_some_and(|s| Ok(s.key) != net.key.public()),
                    Err(_) => true,
                };
            if special || stranger {
                let mut refusal = Refusal::from(Code::NameInUse);
                let name = Value::Text(name.to_owned());
                refusal.values.insert("name".to_owned(), name);
                return Err(refusal);
            }
        }
        Ok(())
    }

    /// The interfaces that are not to be written to, each with its fault. An interface is ours
    /// only if its key is one we gave it or shall give it, or if it has none yet.
    pub(super) fn strangers(&mut self, state: &State, faults: &mut Vec<Fault>) -> Vec<IfName> {
        let mut foreign = Vec::new();
        for net in state.networks.iter().filter(|n| !n.stopped) {
            if self.unheard(&net.name, net.engine) {
                continue;
            }
            let wanted = net.key.public().ok();
            let mut seen = self.engine(net.engine).read(&net.name);
            if net.engine == EngineKind::Fvpnq {
                faults.extend(self.hand_over(net).err());
                // Not started yet: the unit comes with the links.
                seen = seen.or(Ok(None));
            } else if seen.is_err() {
                // The interface that `fv run` still has goes with its unit.
                let unit = UnitName::Network(net.name.clone());
                if self.parts.supervisor.running(unit.clone()) == Ok(true) {
                    faults.extend(self.parts.supervisor.stop(unit).err());
                    seen = self.parts.kernel.read(&net.name);
                }
            }
            let fault = match seen {
                Ok(Some(seen))
                    if Some(seen.key) != wanted && !self.routine.ours.is(&net.name, &seen.key) =>
                {
                    let code = Code::NameInUse;
                    plain(Step::Link, &net.name, code, Kind::Refused)
                }
                Ok(_) => continue,
                // What the engine of the kernel cannot read may be another kind of interface.
                Err(fault) => on(fault, &net.name),
            };
            faults.push(fault);
            foreign.push(net.name.clone());
        }
        for (name, key) in state.exits.iter().filter_map(file_exit) {
            let fault = match self.parts.kernel.read(&name) {
                Ok(Some(seen)) if seen.key != key && !self.routine.ours.is(&name, &seen.key) => {
                    plain(Step::Exit, &name, Code::NameInUse, Kind::Refused)
                }
                Ok(_) => continue,
                Err(fault) => Self::exit_error(fault, &name),
            };
            faults.push(fault);
            foreign.push(name);
        }
        foreign
    }

    /// `fv run` makes its interface itself, so the kernel's own of that name goes first.
    fn hand_over(&self, net: &Network) -> Result<(), Fault> {
        let wanted = net.key.public().ok();
        match self.parts.kernel.read(&net.name) {
            Ok(Some(seen))
                if Some(seen.key) == wanted || self.routine.ours.is(&net.name, &seen.key) =>
            {
                self.parts.machine.link_del(&net.name)
            }
            Ok(Some(_)) => Err(plain(Step::Link, &net.name, Code::NameInUse, Kind::Refused)),
            // None, or the one of `fv run`, which is of another kind.
            _ => Ok(()),
        }
    }

    /// Forgets the interfaces of files that are not ours after all: one that was to be adopted
    /// ran before, and goes on without us if that was not saved.
    pub(super) fn give_back(&mut self, state: &State) {
        let names = self.routine.ours.names();
        let back = |name: &&IfName| {
            let wanted = state.networks.iter().any(|n| n.name == **name);
            !wanted && self.files.edited(name) && self.network(name).is_none()
        };
        for name in names.filter(back).cloned().collect::<Vec<_>>() {
            self.forget(&name);
        }
    }

    /// Removes the interface of a network that is stopped or gone, if it is one we made.
    pub(super) fn take_away(&mut self, name: &IfName) -> Result<(), Fault> {
        if !self.routine.ours.has(name) {
            return Ok(());
        }
        let seen = self.parts.kernel.read(name).ok().flatten();
        if seen.is_some_and(|s| self.routine.ours.is(name, &s.key)) {
            let gone = self.parts.machine.link_del(name);
            gone.map_err(|fault| on(fault, name))?;
        }
        self.forget(name);
        Ok(())
    }

    /// Takes the devices away that may not connect, and does nothing else: where nothing may be
    /// added, a device that was paused or removed is cut all the same.
    pub(super) fn cut(&self, state: &State, foreign: &[IfName], faults: &mut Vec<Fault>) {
        let gone = self.routine.ours.names();
        // The peer of an exit is its provider.
        let gone = gone.filter(|name| exit_of_interface(name.as_str()).is_none());
        let names: BTreeSet<&IfName> = state
            .networks
            .iter()
            .map(|n| &n.name)
            .chain(gone)
            .filter(|name| !foreign.contains(name))
            .collect();
        for name in names {
            let net = state.networks.iter().find(|n| &n.name == name);
            let kind = net.map_or(EngineKind::Wireguard, |n| n.engine);
            if self.unheard(name, kind) {
                continue;
            }
            faults.extend(self.cut_one(name, kind, net).err());
        }
    }

    /// The same for one interface.
    pub(super) fn cut_one(
        &self,
        name: &IfName,
        kind: EngineKind,
        net: Option<&Network>,
    ) -> Result<(), Fault> {
        let wanted: BTreeSet<PublicKey> = net
            .filter(|n| !n.stopped)
            .map(|n| tunnel(n).peers.iter().map(|p| p.key).collect())
            .unwrap_or_default();
        let engine = self.engine(kind);
        let Ok(Some(seen)) = engine.read(name) else {
            return Ok(());
        };
        let ops: Vec<Op> = seen
            .peers
            .iter()
            .filter(|p| !wanted.contains(&p.peer.key))
            .map(|p| Op::Drop(p.peer.key))
            .collect();
        if ops.is_empty() {
            return Ok(());
        }
        engine.send(name, &ops).map_err(|f| on(f, name))
    }

    /// Whether a network is left alone for now, because what it needs was written again and
    /// again: on fvpnq each time costs its devices their session. A change of ours never waits.
    pub(super) fn waits(&mut self, net: &Network, want: &Tunnel) -> Option<Fault> {
        let now = self.now();
        let seen = self.engine(net.engine).read(&net.name).ok().flatten();
        let ops = seen.map(|seen| diff(want, &seen, now)).unwrap_or_default();
        let all = &mut self.routine.ours.repairs;
        let known = all.get_mut(&net.name).filter(|r| r.want == *want);
        let Some(known) = known else {
            let new = Repairs {
                want: want.clone(),
                times: 0,
                last: now.boot,
                fault: None,
            };
            all.insert(net.name.clone(), new);
            return None;
        };
        if ops.iter().all(|op| matches!(op, Op::Drop(_))) {
            return None;
        }
        let passed = now.boot.saturating_sub(known.last);
        if passed > ROW {
            known.times = 0;
        }
        if known.times >= REPAIRS && passed < WAIT {
            let code = Code::KeptRemoving;
            let said = known.fault.clone();
            return Some(
                said.unwrap_or_else(|| plain(Step::Devices, &net.name, code, Kind::NotReady)),
            );
        }
        (known.times, known.last) = (known.times + 1, now.boot);
        None
    }

    /// What came of writing to a network.
    pub(super) fn repaired(&mut self, net: &IfName, fault: Option<&Fault>) {
        if let Some(known) = self.routine.ours.repairs.get_mut(net) {
            known.fault = fault.cloned();
        }
    }
}

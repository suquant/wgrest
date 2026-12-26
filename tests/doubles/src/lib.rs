//! Stand-ins for tests: an engine, a store and a supervisor that live in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use wgrest_core::code::{Code, Values};
use wgrest_core::conf;
use wgrest_core::model::{Bundle, IfName, Secret};
use wgrest_core::tunnel::{Op, Seen, SeenPeer};
use wgrest_core::wire::{Fault, Kind, Step};
use wgrest_host::seams::{Engine, Loaded, Stamp, Store, StoreError, Supervisor, Unit, UnitName};

mod contract;

pub use contract::contract;

/// A lock that a panicked test does not poison for the next look.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Keeps devices in memory and can be told to fail at the n-th op it is given.
#[derive(Default)]
pub struct FakeEngine {
    pub nets: Mutex<BTreeMap<IfName, Seen>>,
    /// Every op that was taken, in order.
    pub sent: Mutex<Vec<Op>>,
    /// Counts from 1 over all `send` calls; the op with this number is refused, once.
    pub fail_at: Mutex<Option<usize>>,
    taken: Mutex<usize>,
}

impl Engine for FakeEngine {
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault> {
        Ok(lock(&self.nets).get(net).cloned())
    }

    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        let refused = || Fault {
            step: Step::Devices,
            network: Some(net.clone()),
            code: Code::NotApplied,
            values: Values::new(),
            kind: Kind::Refused,
        };
        for op in ops {
            let mut taken = lock(&self.taken);
            *taken += 1;
            let mut fail_at = lock(&self.fail_at);
            if *fail_at == Some(*taken) {
                *fail_at = None;
                return Err(refused());
            }
            let mut nets = lock(&self.nets);
            // Like a new interface, one without a key is not there until it gets one.
            if let Op::Key(key) = op {
                let public = key.public().map_err(|_| refused())?;
                let empty = Seen {
                    key: public,
                    port: 0,
                    policy: None,
                    peers: Vec::new(),
                };
                nets.entry(net.clone()).or_insert(empty).key = public;
            }
            let seen = nets.get_mut(net).ok_or_else(refused)?;
            match op {
                Op::Key(_) => {}
                Op::Port(port) => seen.port = *port,
                Op::Policy(policy) => seen.policy = Some(*policy),
                Op::Drop(key) => seen.peers.retain(|p| p.peer.key != *key),
                Op::Put(peer) => {
                    seen.peers.retain(|p| p.peer.key != peer.key);
                    seen.peers.push(SeenPeer {
                        peer: peer.clone(),
                        handshake: None,
                        rx: 0,
                        tx: 0,
                        quantum: None,
                    });
                }
            }
            lock(&self.sent).push(op.clone());
        }
        Ok(())
    }
}

/// Keeps the files in memory.
pub struct FakeStore {
    pub files: Bundle,
    /// What the next `save` answers instead of writing.
    pub refuse: Option<StoreError>,
    /// Counts what somebody else wrote.
    pub touched: u64,
    /// What `found` answers.
    pub found: Vec<(IfName, Option<Secret>)>,
}

impl FakeStore {
    pub fn new(files: Bundle) -> Self {
        Self {
            files,
            refuse: None,
            touched: 0,
            found: Vec::new(),
        }
    }

    fn loaded(&self) -> Loaded {
        let (state, broken) = conf::state(&self.files);
        Loaded {
            state,
            raw: self.files.clone(),
            revision: self.files.revision(),
            broken,
        }
    }
}

impl Store for FakeStore {
    fn load(&mut self) -> Result<Loaded, StoreError> {
        Ok(self.loaded())
    }

    fn stamp(&self) -> Result<Stamp, StoreError> {
        Ok(Stamp(vec![wgrest_host::seams::FileStamp {
            path: "memory".into(),
            size: self.touched,
            modified: (0, 0),
            inode: 0,
        }]))
    }

    fn found(&self) -> Result<Vec<(IfName, Option<Secret>)>, StoreError> {
        Ok(self.found.clone())
    }

    fn save(&mut self, _from: &Loaded, to: &Bundle) -> Result<Loaded, StoreError> {
        if let Some(error) = self.refuse.clone() {
            return Err(error);
        }
        self.files = to.clone();
        Ok(self.loaded())
    }

    fn hold(&mut self, _old: Option<&Loaded>) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Remembers which units run.
#[derive(Default)]
pub struct FakeSupervisor {
    pub running: Mutex<BTreeSet<String>>,
}

impl Supervisor for FakeSupervisor {
    fn ensure(&self, unit: &Unit) -> Result<(), Fault> {
        lock(&self.running).insert(unit.name.to_string());
        Ok(())
    }

    fn stop(&self, name: UnitName) -> Result<(), Fault> {
        lock(&self.running).remove(&name.to_string());
        Ok(())
    }

    fn running(&self, name: UnitName) -> Result<bool, Fault> {
        Ok(lock(&self.running).contains(&name.to_string()))
    }
}

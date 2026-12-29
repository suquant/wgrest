//! A machine in memory and the files of the contract, for the tests of the keeper.
#![allow(clippy::unwrap_used, clippy::panic, dead_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value as Json};
use wgrest_core::code::{Code, Value, Values};
use wgrest_core::model::{
    Bundle, BundleFile, DeviceId, ExitId, ExitRef, HostFile, IfName, Location, Refusal, Secret,
    StartedBy, State,
};
use wgrest_core::tunnel::{NetPlan, Now, Op, SecretKey, Seen};
use wgrest_core::wire::{
    AppsLive, AppsState, CheckName, CheckResult, CheckStep, EngineDoc, EngineState, ExitStatus,
    ExitTarget, Facts, Fault, FirewallFound, FixStep, ForestVpnCtx, Kind, LinkFact, LocationDoc,
    Message, Pair, Probe, RefusedChange, RouteFact, Step, Tier,
};
use wgrest_doubles::{lock, FakeEngine, FakeStore, FakeSupervisor};
use wgrest_host::keeper::{ForestVpn, Keeper, KeeperParts, Machine, Slow, Walk};
use wgrest_host::net::Wake;
use wgrest_host::seams::{
    Engine, FileStamp, Loaded, Stamp, Store, StoreError, Supervisor, Unit, UnitName,
};

/// What a test can turn while the keeper runs.
#[derive(Default)]
pub struct World {
    /// Seconds added to the clock.
    pub later: AtomicU64,
    /// The wall clock is not synchronised.
    pub unsure: std::sync::Mutex<bool>,
    pub forestvpn: std::sync::Mutex<ForestVpnCtx>,
    pub host: std::sync::Mutex<HostFile>,
    /// The step of the plan that fails, and how.
    pub broken: std::sync::Mutex<Option<(Step, Kind)>>,
    /// The steps that were applied, in order.
    pub steps: std::sync::Mutex<Vec<Step>>,
    /// The network that the broken step names.
    pub broken_on: std::sync::Mutex<Option<IfName>>,
    /// What the machine is like cannot be read.
    pub blind: std::sync::Mutex<bool>,
    /// The interfaces of the last step of the links.
    pub links: std::sync::Mutex<Vec<String>>,
    pub deleted: std::sync::Mutex<Vec<String>>,
    /// How often the packets at the ports were counted.
    pub counted: AtomicUsize,
    /// How many have come to the port of wg0 since the table was loaded.
    pub packets: AtomicU64,
    /// An interface cannot be deleted.
    pub stuck: std::sync::Mutex<bool>,
    /// The nft text of the last guard, and those of all.
    pub guard: std::sync::Mutex<String>,
    pub guards: std::sync::Mutex<Vec<String>>,
    /// What was asked of the units, in order.
    pub units: std::sync::Mutex<Vec<String>>,
    pub supervisor: FakeSupervisor,
    pub engine: Arc<FakeEngine>,
    pub text: Arc<FakeEngine>,
    /// Makes every read of fvpnq hang until it gives up.
    pub hang: std::sync::Mutex<bool>,
    /// Whether an exit's resolver answers.
    pub answers: std::sync::Mutex<Option<bool>>,
    /// The questions through exits: interface and resolver.
    pub probes: std::sync::Mutex<Vec<String>>,
    /// The sources that are led into an exit's table.
    pub led: std::sync::Mutex<Vec<String>>,
    /// The host names that were looked up.
    pub lookups: std::sync::Mutex<Vec<String>>,
    /// The devices that were sent a packet.
    pub called: std::sync::Mutex<Vec<String>>,
    /// What was asked of ForestVPN.
    pub account_calls: std::sync::Mutex<Vec<String>>,
    /// Units, ForestVPN and the engine's file, in the order they were touched.
    pub order: std::sync::Mutex<Vec<String>>,
    /// ForestVPN does not take a sign-out.
    pub stays_linked: std::sync::Mutex<bool>,
    /// The place the engine has.
    pub place: std::sync::Mutex<Option<Location>>,
    /// What the engine says, and why.
    pub engine_state: std::sync::Mutex<Option<(EngineState, Option<&'static str>)>>,
    /// The folder of the keeper that `keeper` made.
    pub folder: std::sync::Mutex<Option<PathBuf>>,
    /// The engine refuses a change of place, and may name when the refusal ends.
    pub refuses: std::sync::Mutex<Option<Option<u64>>>,
    /// The engine does not take a change of place, and answers this.
    pub not_taken: std::sync::Mutex<Option<Code>>,
    /// The code of that refusal, in place of the one of used-up connections.
    pub refusal: std::sync::Mutex<Option<&'static str>>,
    /// The place it refused last.
    pub refused: std::sync::Mutex<Option<Location>>,
    /// The engine gives no reply.
    pub silent: std::sync::Mutex<bool>,
    /// Held by a test to keep the check, the lookups and the probes running.
    pub check_gate: Arc<std::sync::Mutex<()>>,
    /// The lookups and probes that run now, and the most there were at once.
    pub busy: Arc<(AtomicUsize, AtomicUsize)>,
    /// No name is found.
    pub no_names: std::sync::Mutex<bool>,
    pub fixed: std::sync::Mutex<Vec<String>>,
    /// The machine's kernel has no IPv6.
    pub no_six: std::sync::Mutex<bool>,
    /// The machine is a router.
    pub router: std::sync::Mutex<bool>,
    /// Each `hold` of the store: whether a copy is kept.
    pub holds: std::sync::Mutex<Vec<bool>>,
    /// The address of the card with the default route, if there is one.
    pub uplink: std::sync::Mutex<Option<&'static str>>,
    /// The machine has no default route.
    pub offline: std::sync::Mutex<bool>,
    /// The files look touched each time, as after a save that did not finish.
    pub touched: std::sync::Mutex<bool>,
    /// The store, so that a test can read and change what is on the disk.
    pub disk: std::sync::Mutex<Option<Disk>>,
    started: Option<Instant>,
}

/// What lies on the disk and how the disk behaves.
pub struct Disk {
    pub store: FakeStore,
}

struct Shared(Arc<World>);

impl Store for Shared {
    fn load(&mut self) -> Result<Loaded, StoreError> {
        lock(&self.0.disk).as_mut().unwrap().store.load()
    }
    fn stamp(&self) -> Result<Stamp, StoreError> {
        let mut stamp = lock(&self.0.disk).as_ref().unwrap().store.stamp()?;
        if *lock(&self.0.touched) {
            let now = std::time::UNIX_EPOCH.elapsed().unwrap();
            stamp.0.push(FileStamp {
                path: "next.json".into(),
                size: 0,
                modified: (now.as_secs() as i64, now.subsec_nanos().into()),
                inode: 0,
            });
        }
        Ok(stamp)
    }
    fn found(&self) -> Result<Vec<(IfName, Option<Secret>)>, StoreError> {
        lock(&self.0.disk).as_ref().unwrap().store.found()
    }
    fn save(&mut self, from: &Loaded, to: &Bundle) -> Result<Loaded, StoreError> {
        lock(&self.0.disk).as_mut().unwrap().store.save(from, to)
    }
    fn hold(&mut self, old: Option<&Loaded>) -> Result<(), StoreError> {
        lock(&self.0.holds).push(old.is_some());
        Ok(())
    }
}

struct Units(Arc<World>);

impl Supervisor for Units {
    fn ensure(&self, unit: &Unit) -> Result<(), Fault> {
        let mesh = unit.args.iter().any(|a| a == "--mesh");
        let mesh = if mesh { " --mesh" } else { "" };
        lock(&self.0.units).push(format!("ensure {}{mesh}", unit.name));
        lock(&self.0.order).push(format!("ensure {}{mesh}", unit.name));
        self.0.supervisor.ensure(unit)
    }
    fn stop(&self, name: UnitName) -> Result<(), Fault> {
        lock(&self.0.units).push(format!("stop {name}"));
        lock(&self.0.order).push(format!("stop {name}"));
        self.0.supervisor.stop(name)
    }
    fn running(&self, name: UnitName) -> Result<bool, Fault> {
        self.0.supervisor.running(name)
    }
}

struct Account(Arc<World>);

impl Account {
    fn called(&self, what: &str) {
        lock(&self.0.account_calls).push(what.to_owned());
        lock(&self.0.order).push(what.to_owned());
    }
}

impl ForestVpn for Account {
    fn status(&self) -> Result<ExitStatus, Refusal> {
        lock(&self.0.account_calls).push("status".to_owned());
        if *lock(&self.0.silent) {
            return Err(Code::ExitNoAnswer.into());
        }
        let known = *lock(&self.0.forestvpn);
        let runs = lock(&self.0.supervisor.running).contains("wgrest-exit.service");
        let (state, reason) = lock(&self.0.engine_state).unwrap_or((EngineState::Connected, None));
        Ok(ExitStatus {
            state: if runs { state } else { EngineState::NotRunning },
            reason: reason.map(str::to_owned),
            until: reason
                .map(|_| 4_000_000_000)
                .or(lock(&self.0.refuses).flatten()),
            tier: Some(if known.linked && !known.free {
                Tier::Premium
            } else {
                Tier::Free
            }),
            location: lock(&self.0.place).clone(),
            city: None,
            linked: runs && known.linked,
            refused_change: lock(&self.0.refused).clone().map(|location| RefusedChange {
                location,
                code: lock(&self.0.refusal)
                    .unwrap_or("cp.quota_exceeded")
                    .to_owned(),
                again: None,
            }),
        })
    }
    fn locations(&self) -> Result<Vec<LocationDoc>, Refusal> {
        Ok(vec![LocationDoc {
            id: "de-fra".parse().unwrap(),
            city: "Frankfurt".to_owned(),
            country: "Germany".to_owned(),
            min_tier: Tier::Free,
            locked: false,
        }])
    }
    fn set_location(&self, place: &Location, spend: bool) -> Result<(), Refusal> {
        self.called(&format!("set_location {place} {spend}"));
        if let Some(code) = *lock(&self.0.not_taken) {
            return Err(code.into());
        }
        if lock(&self.0.refuses).is_some() {
            *lock(&self.0.refused) = Some(place.clone());
        } else {
            *lock(&self.0.place) = Some(place.clone());
            *lock(&self.0.refused) = None;
        }
        Ok(())
    }
    fn pair(&self) -> Result<Pair, Refusal> {
        self.called("pair");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        Ok(Pair {
            code: Secret::new("ABCD-1234".to_owned()),
            open: "https://example.net/add#ABCD-1234".to_owned(),
            until: now.as_secs() + self.0.later.load(Ordering::Relaxed) + 600,
        })
    }
    fn pair_end(&self) -> Result<(), Refusal> {
        self.called("pair_end");
        Ok(())
    }
    fn link(&self, _account: &Secret) -> Result<(), Refusal> {
        self.called("link");
        lock(&self.0.forestvpn).linked = true;
        Ok(())
    }
    fn unlink(&self) -> Result<(), Refusal> {
        self.called("unlink");
        if *lock(&self.0.stays_linked) {
            return Err(Code::NotApplied.into());
        }
        lock(&self.0.forestvpn).linked = false;
        Ok(())
    }
    fn apps_tick(&self, wanted: bool, _found: &[FirewallFound], _now: Now) -> AppsLive {
        self.called(&format!("apps_tick {wanted}"));
        AppsLive {
            state: match wanted {
                // Removed in the app.
                true if !lock(&self.0.forestvpn).linked => AppsState::Unlinked,
                true => AppsState::On,
                false => AppsState::Connecting,
            },
            reason: None,
            using: 0,
            since: None,
            name: None,
        }
    }
}

/// The kernel, in which the interface of `fv run` is one of another kind while its unit runs.
struct Kernel(Arc<World>);

impl Engine for Kernel {
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault> {
        let runs = self.0.supervisor.running(UnitName::Network(net.clone()));
        if runs == Ok(true) || net.as_str() == "eth0" {
            return Err(Fault {
                step: Step::Devices,
                network: Some(net.clone()),
                code: Code::NameInUse,
                values: Values::new(),
                kind: Kind::Refused,
            });
        }
        self.0.engine.read(net)
    }
    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        self.0.engine.send(net, ops)
    }
}

struct Text(Arc<World>);

impl Engine for Text {
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault> {
        // As the text socket: it gives up after 2 s.
        if *lock(&self.0.hang) {
            std::thread::sleep(Duration::from_secs(2));
            return Err(Fault::not_ready(Step::Devices));
        }
        self.0.text.read(net)
    }
    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        self.0.text.send(net, ops)
    }
}

struct Fake(Arc<World>);

impl Fake {
    /// Slow work that ends once the gate is open.
    fn slow<T: Send + 'static>(&self, result: T) -> Slow<T> {
        let (gate, busy) = (self.0.check_gate.clone(), self.0.busy.clone());
        Box::new(move || {
            let now = busy.0.fetch_add(1, Ordering::SeqCst) + 1;
            busy.1.fetch_max(now, Ordering::SeqCst);
            drop(lock(&gate));
            busy.0.fetch_sub(1, Ordering::SeqCst);
            result
        })
    }
}

impl Machine for Fake {
    fn now(&self) -> Now {
        let later = Duration::from_secs(self.0.later.load(Ordering::Relaxed));
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let since = self.0.started.map(|at| at.elapsed()).unwrap_or_default();
        Now {
            wall: (wall + later).as_secs(),
            boot: Duration::from_secs(1000) + since + later,
        }
    }
    fn clock_synchronised(&self) -> bool {
        !*lock(&self.0.unsure)
    }
    fn boot_id(&self) -> Option<String> {
        Some("one boot".to_owned())
    }
    fn facts(&self) -> Result<Facts, Fault> {
        if *lock(&self.0.blind) {
            return Err(Fault::not_ready(Step::Guard));
        }
        let mut facts = Facts {
            openwrt: *lock(&self.0.router),
            no_ipv6: *lock(&self.0.no_six),
            ..Facts::default()
        };
        if let Some(address) = *lock(&self.0.uplink) {
            facts.links.push(LinkFact {
                name: "eth0".to_owned(),
                up: true,
                addresses: vec![address.parse().unwrap()],
                mtu: 1500,
                bridge: false,
            });
            facts.routes.push(RouteFact {
                dest: "0.0.0.0/0".parse().unwrap(),
                gateway: None,
                device: "eth0".to_owned(),
                table: 254,
                protocol: 4,
                metric: 0,
            });
        }
        if *lock(&self.0.offline) {
            facts.links.push(LinkFact {
                name: "lo".to_owned(),
                up: true,
                addresses: Vec::new(),
                mtu: 65536,
                bridge: false,
            });
        }
        Ok(facts)
    }
    fn apply(&self, plan: &NetPlan, step: Step) -> Result<(), Fault> {
        if step == Step::Policy {
            let led = plan.rules.iter().filter(|r| r.pref == 7001);
            *lock(&self.0.led) = led.filter_map(|r| r.from.map(|f| f.to_string())).collect();
        }
        if step == Step::Guard {
            lock(&self.0.guard).clone_from(&plan.nft);
            lock(&self.0.guards).push(plan.nft.clone());
        }
        if step == Step::Link {
            *lock(&self.0.links) = plan.links.iter().map(|l| l.name.clone()).collect();
        }
        lock(&self.0.steps).push(step);
        match *lock(&self.0.broken) {
            Some((broken, kind)) if broken == step => Err(Fault {
                step,
                network: lock(&self.0.broken_on).clone(),
                code: if kind == Kind::Refused {
                    Code::NotApplied
                } else {
                    Code::NotReady
                },
                values: Values::new(),
                kind,
            }),
            _ => Ok(()),
        }
    }
    fn link_del(&self, net: &IfName) -> Result<(), Fault> {
        if *lock(&self.0.stuck) {
            return Err(Fault::not_ready(Step::Link));
        }
        lock(&self.0.deleted).push(net.to_string());
        lock(&self.0.engine.nets).remove(net);
        Ok(())
    }
    fn started_by(&self, _net: &IfName) -> StartedBy {
        StartedBy::Nothing
    }
    fn wg_quick_off(&self, _net: &IfName) -> Result<(), Fault> {
        Ok(())
    }
    fn arrived(&self) -> BTreeMap<IfName, u64> {
        self.0.counted.fetch_add(1, Ordering::Relaxed);
        let packets = self.0.packets.load(Ordering::Relaxed);
        [("wg0".parse().unwrap(), packets)].into()
    }
    fn wake(&self) -> Option<Receiver<Wake>> {
        None
    }
    fn forestvpn(&self) -> ForestVpnCtx {
        *lock(&self.0.forestvpn)
    }
    fn resolve(&self, endpoint: String) -> Slow<Option<SocketAddr>> {
        lock(&self.0.lookups).push(endpoint);
        let found = !*lock(&self.0.no_names);
        self.slow(found.then(|| "192.0.2.7:51820".parse().unwrap()))
    }
    fn call(&self, devices: &[IpAddr]) {
        lock(&self.0.called).extend(devices.iter().map(ToString::to_string));
    }
    fn probe(&self, target: ExitTarget, now: Now) -> Slow<Probe> {
        lock(&self.0.probes).push(format!("{} {}", target.interface, target.resolver));
        let answers = lock(&self.0.answers).unwrap_or(true);
        self.slow(Probe {
            at: now.wall,
            took: answers.then_some(Duration::from_millis(20)),
        })
    }
    fn check(&self, _state: State, _device: Option<DeviceId>) -> Walk {
        let gate = self.0.check_gate.clone();
        Box::new(move |progress| {
            drop(lock(&gate));
            let step = |step, exit, result| CheckStep { step, exit, result };
            let broken = |code| CheckResult::Broken {
                code,
                values: Values::new(),
            };
            let mut large = Values::new();
            large.insert("bytes".to_owned(), Value::Number(1380));
            progress(vec![
                step(CheckName::Engine, None, broken(Code::EngineStopped)),
                step(
                    CheckName::Exit,
                    Some(ExitRef::Via(ExitId::ForestVpn)),
                    broken(Code::ExitNoAnswer),
                ),
                step(
                    CheckName::LargePackets,
                    None,
                    CheckResult::Warn {
                        code: Code::LargePacketsLost,
                        values: large,
                    },
                ),
            ]);
            Ok(())
        })
    }
    fn fix(&self, step: FixStep) -> Result<(), Fault> {
        let word = serde_json::to_value(step).unwrap();
        lock(&self.0.fixed).push(word.as_str().unwrap().to_owned());
        Ok(())
    }
    fn engine_facts(&self) -> Result<EngineDoc, Refusal> {
        Ok(EngineDoc {
            publisher: "ForestVPN".to_owned(),
            licence: String::new(),
            contacts: Vec::new(),
            url: None,
            version: None,
            size: None,
            sha256: None,
            installed: None,
            downloads: false,
            available: true,
        })
    }
    fn engine_install(&self, _lowest_seq: u64) -> Slow<Result<u64, Refusal>> {
        lock(&self.0.forestvpn).engine = true;
        Box::new(|| Ok(7))
    }
    fn engine_back(&self) -> Result<(), Refusal> {
        lock(&self.0.order).push("engine_back".to_owned());
        Ok(())
    }
    fn engine_remove(&self) -> Result<(), Refusal> {
        lock(&self.0.order).push("engine_remove".to_owned());
        let mut known = lock(&self.0.forestvpn);
        (known.engine, known.linked) = (false, false);
        Ok(())
    }
    fn host(&self) -> HostFile {
        lock(&self.0.host).clone()
    }
    fn host_name(&self) -> String {
        "attic-server".to_owned()
    }
}

pub const TOKEN: &str = "wgr_contract-test-token-not-a-secret";

/// The stored form of `contract-password`, with the fewest rounds that are taken.
pub const PASSWORD: &str = "pbkdf2-sha256$100000$00000000000000000000000000000000$";

fn stored() -> String {
    let mut hash = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(100_000).unwrap(),
        &[0; 16],
        b"contract-password",
        &mut hash,
    );
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("{PASSWORD}{hex}")
}

pub fn public(n: u8) -> String {
    SecretKey::new([n; 32]).public().unwrap().to_string()
}

/// The two networks' files and the settings, as `state.json` of the double says them.
pub fn files(preset: bool) -> Vec<(&'static str, String)> {
    let base = include_str!("../../../../tests/contract/files/wg0.conf");
    let device = |id: &str, name: &str, more: &str, key: u8, n: u8| {
        format!(
            "\n[Peer]\n# Id = {id}\n# Name = {name}\n{more}PublicKey = {}\nAllowedIPs = 10.86.12.{n}/32, fd4c:91e2:77a0::{n}/128\n",
            public(key)
        )
    };
    let wg0 = format!(
        "{base}{}{}",
        device("k7m2q9x4", "Rosa phone", "# Person = Rosa\n", 61, 2),
        device("p3x8c1va", "Blue laptop", "", 62, 3),
    );
    let settings = include_str!("../../../../tests/contract/files/wgrest.conf");
    let setup = if preset {
        "# Setup = preset until 2099-01-01T00:00:00Z\n"
    } else {
        ""
    };
    let settings = format!(
        "{settings}\n[Admin]\n# Name = rosa\n# Password = {}\n{setup}",
        stored()
    );
    vec![("wireguard/wg0.conf", wg0), ("wgrest.conf", settings)]
}

pub fn bundle(files: &[(&str, String)]) -> Bundle {
    Bundle {
        format: Bundle::FORMAT,
        wgrest: "3.0.0".into(),
        made: 0,
        files: files
            .iter()
            .map(|(name, text)| {
                let name: BundleFile = name.parse().unwrap();
                (name, Secret::new(text.clone()))
            })
            .collect(),
        rest: Default::default(),
    }
}

/// A file that was copied to the server and is not ours.
pub fn stranger() -> Secret {
    Secret::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.9.0.1/24\nListenPort = 51900\nPostUp = iptables -A FORWARD\n",
        wgrest_core::tunnel::base64_key(&[77; 32])
    ))
}

pub fn world(files: &[(&str, String)]) -> Arc<World> {
    let world = World {
        started: Some(Instant::now()),
        disk: std::sync::Mutex::new(Some(Disk {
            store: FakeStore::new(bundle(files)),
        })),
        ..World::default()
    };
    Arc::new(world)
}

static FOLDERS: AtomicU64 = AtomicU64::new(0);

/// A folder of this test's own.
pub fn folder() -> PathBuf {
    let n = FOLDERS.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("wgrest-keeper-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn parts(world: &Arc<World>, dir: &std::path::Path, confirm: u64) -> KeeperParts {
    KeeperParts {
        store: Box::new(Shared(world.clone())),
        supervisor: Box::new(Units(world.clone())),
        kernel: Arc::new(Kernel(world.clone())),
        text: Arc::new(Text(world.clone())),
        forestvpn: Arc::new(Account(world.clone())),
        machine: Box::new(Fake(world.clone())),
        run: dir.join("run"),
        log: dir.join("log.jsonl"),
        socket: None,
        confirm: Duration::from_secs(confirm),
    }
}

pub fn keeper(world: &Arc<World>) -> Keeper {
    let dir = folder();
    *lock(&world.folder) = Some(dir.clone());
    let mut keeper = Keeper::start(parts(world, &dir, 60)).unwrap();
    assert_eq!(keeper.apply_all(), []);
    keeper
}

/// Outside the VPN.
pub const OUTSIDE: &str = "203.0.113.9";

/// A message as web sends it, from this address on this connection.
pub fn web(id: u64, auth: &Json, act: Json, ip: &str, connection: u64) -> Message {
    let via = json!({"ip": ip, "https": true, "connection": connection});
    let mut message = json!({"id": id, "via": via, "do": act});
    if !auth.is_null() {
        message["auth"] = auth.clone();
    }
    serde_json::from_value(message).unwrap()
}

pub fn token() -> Json {
    json!({ "token": TOKEN })
}

pub fn ask(keeper: &mut Keeper, auth: &Json, act: Json) -> Json {
    ask_from(keeper, auth, act, OUTSIDE, 1)
}

pub fn ask_from(keeper: &mut Keeper, auth: &Json, act: Json, ip: &str, connection: u64) -> Json {
    let reply = keeper.answer(web(7, auth, act, ip, connection));
    assert_eq!(reply.id, 7);
    serde_json::to_value(&reply.reply).unwrap()
}

pub fn code(reply: &Json) -> &str {
    reply["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
}

pub fn change(what: Json) -> Json {
    json!({"change": {"change": what}})
}

pub fn saved(world: &World) -> String {
    let disk = lock(&world.disk);
    let files = &disk.as_ref().unwrap().store.files.files;
    files.values().map(|t| t.expose().to_owned()).collect()
}

pub fn later(world: &World, keeper: &mut Keeper, seconds: u64) {
    world.later.fetch_add(seconds, Ordering::Relaxed);
    keeper.tick();
}

pub fn login(keeper: &mut Keeper, password: &str) -> Json {
    let act = json!({"login": {"name": "rosa", "password": password}});
    ask(keeper, &Json::Null, act)
}

pub fn session(keeper: &mut Keeper) -> Json {
    let reply = login(keeper, "contract-password");
    json!({"session": reply["session"]["session"]})
}

/// Lets the keeper take what its threads send until `done` holds.
pub fn until(keeper: &mut Keeper, mut done: impl FnMut(&mut Keeper) -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done(keeper) {
        assert!(Instant::now() < end, "not in time");
        let hello = json!({"id": 1, "do": "hello"});
        keeper.answer_shell(serde_json::from_value::<Message>(hello).unwrap());
        std::thread::sleep(Duration::from_millis(5));
    }
}

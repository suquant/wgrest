//! One body for both engines. The kernel ones and the budgets are run by `tests/netns/engine.sh`,
//! the others anywhere, against the stand-in of the text socket.

use std::net::IpAddr;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wgrest_core::code::{Value, Values};
use wgrest_core::diff::diff;
use wgrest_core::tunnel::{
    parse_base64_key, IpNet, Obfuscation, Peer, PostQuantum, PublicKey, QuantumPolicy, SecretKey,
};

use super::*;
use crate::kernel::Kernel;
use crate::netlink;
use crate::text::TextSocket;

#[path = "../../../../tests/doubles/text-engine/serve.rs"]
mod stand_in;

fn net(name: &str) -> IfName {
    name.parse().unwrap()
}

fn now() -> Now {
    Now {
        wall: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        boot: Duration::ZERO,
    }
}

fn public(n: u16) -> PublicKey {
    let mut key = [3; 32];
    // Not in the first byte, whose low bits a private key does not use.
    key[1..3].copy_from_slice(&n.to_le_bytes());
    SecretKey::new(key).public().unwrap()
}

fn range(text: &str) -> IpNet {
    text.parse().unwrap()
}

fn peer(n: u16) -> Peer {
    let [high, low] = n.to_be_bytes();
    let ip = IpAddr::from([10, 100 + high, low, 2]);
    Peer {
        key: public(n),
        shared: None,
        allowed: vec![IpNet::new(ip, 32).unwrap()],
        endpoint: None,
        keepalive: 0,
    }
}

fn tunnel(peers: Vec<Peer>) -> Tunnel {
    Tunnel {
        key: SecretKey::new([9; 32]),
        port: 51820,
        policy: None,
        peers,
    }
}

/// An engine that notes what it is given.
struct Noted<'a> {
    engine: &'a dyn Engine,
    sent: Mutex<Vec<Op>>,
}

impl Engine for Noted<'_> {
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault> {
        self.engine.read(net)
    }
    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        self.sent.lock().unwrap().extend_from_slice(ops);
        self.engine.send(net, ops)
    }
}

impl Noted<'_> {
    /// Converges and returns what was sent.
    #[track_caller]
    fn to(&self, net: &IfName, want: &Tunnel) -> Vec<Op> {
        if let Err(fault) = converge(self, net, want, now()) {
            let there = self.read(net).unwrap().unwrap();
            panic!(
                "{fault:?}\nleft {:?}\nthere {there:?}",
                diff(want, &there, now())
            );
        }
        let seen = self.read(net).unwrap().unwrap();
        assert_eq!(diff(want, &seen, now()), [], "not what was wanted");
        std::mem::take(&mut self.sent.lock().unwrap())
    }
}

fn ranges(engine: &dyn Engine, net: &IfName, key: PublicKey) -> Vec<IpNet> {
    let seen = engine.read(net).unwrap().unwrap();
    let mut all = seen
        .peers
        .into_iter()
        .find(|p| p.peer.key == key)
        .unwrap()
        .peer
        .allowed;
    all.sort();
    all
}

fn body(engine: &dyn Engine, name: &str, policy: Option<QuantumPolicy>) {
    let net = net(name);
    let noted = Noted {
        engine,
        sent: Mutex::default(),
    };
    let mut want = tunnel(vec![peer(1), peer(2), peer(3)]);
    want.policy = policy;

    // From nothing, then nothing to do.
    assert!(noted.to(&net, &want).len() >= 5);
    assert_eq!(noted.to(&net, &want), []);

    // Add, change, remove: only the device that differs is written.
    want.peers.push(peer(4));
    assert_eq!(noted.to(&net, &want), [Op::Put(peer(4))]);
    want.peers[1].shared = Some(SecretKey::new([5; 32]));
    want.peers[1].keepalive = 25;
    want.peers[1].endpoint = Some("[2001:db8::7]:4000".parse().unwrap());
    let changed = want.peers[1].clone();
    assert_eq!(noted.to(&net, &want), [Op::Put(changed)]);
    want.peers[1].shared = None;
    want.peers[1].keepalive = 0;
    noted.to(&net, &want);
    let there = engine.read(&net).unwrap().unwrap();
    let two = there
        .peers
        .iter()
        .find(|p| p.peer.key == public(2))
        .unwrap();
    assert_eq!((two.peer.shared.clone(), two.peer.keepalive), (None, 0));
    want.peers.remove(2);
    assert_eq!(noted.to(&net, &want), [Op::Drop(public(3))]);
    want.port = 51821;
    assert_eq!(noted.to(&net, &want), [Op::Port(51821)]);

    // A device the engine does not take, in the middle of 50: it is named, the others are there.
    let own = want.key.public().unwrap();
    let mut many: Vec<Peer> = (10..60).map(peer).collect();
    many[25].key = own;
    want.peers = many;
    let fault = converge(engine, &net, &want, now()).unwrap_err();
    assert_eq!((fault.code, fault.kind), (Code::NotApplied, Kind::Refused));
    assert_eq!(fault.values["device"], Value::Text(own.to_string()));
    assert_eq!(fault.values["step"], Value::Text("devices".to_owned()));
    assert_eq!(fault.network.as_ref(), Some(&net));
    assert_eq!(engine.read(&net).unwrap().unwrap().peers.len(), 49);
    want.peers.remove(25);
    noted.to(&net, &want);

    // Ranges inside each other stay where they are; the same range goes to the last.
    let mut wide = peer(1);
    wide.allowed.push(range("192.168.0.0/16"));
    let mut narrow = peer(2);
    narrow.allowed.push(range("192.168.1.0/24"));
    let mut again = peer(3);
    again.allowed.push(range("192.168.7.9/16"));
    want.peers = vec![wide, narrow, again];
    noted.to(&net, &want);
    assert_eq!(
        ranges(engine, &net, public(1)),
        [range("10.100.0.1/32")].map(|_| peer(1).allowed[0])
    );
    assert_eq!(ranges(engine, &net, public(2)).len(), 2);
    assert_eq!(ranges(engine, &net, public(3)).len(), 2);
    assert_eq!(noted.to(&net, &want), []);

    // A new post-quantum word counts only for devices written after it, so a refused device
    // in the middle must not leave those behind it unwritten.
    if let Some(policy) = want.policy {
        noted.sent.lock().unwrap().clear();
        let mut many: Vec<Peer> = (10..60).map(peer).collect();
        many[25].key = own;
        want.peers = (10..60).map(peer).collect();
        noted.to(&net, &want);
        want.peers = many;
        want.policy = Some(QuantumPolicy {
            post_quantum: PostQuantum::Require,
            ..policy
        });
        converge(&noted, &net, &want, now()).unwrap_err();
        let sent = std::mem::take(&mut *noted.sent.lock().unwrap());
        let last = Op::Put(peer(59));
        assert_eq!(sent.iter().filter(|op| **op == last).count(), 2);
    }

    // A key of low order cannot be asked for: there is no such `PublicKey`.
    assert_eq!(PublicKey::new([0; 32]), Err(Code::KeyInvalid));
}

fn socket_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wgr-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The stand-in behind `<dir>/<name>.sock`; returns every request it gets.
fn stand_in_at(dir: &std::path::Path, name: &str) -> Arc<Mutex<Vec<String>>> {
    let path = dir.join(format!("{name}.sock"));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(path).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let notes = Arc::clone(&requests);
    thread::spawn(move || stand_in::serve(listener, |r| notes.lock().unwrap().push(r.to_owned())));
    requests
}

const QUANTUM: QuantumPolicy = QuantumPolicy {
    obfuscation: Obfuscation::Auto,
    post_quantum: PostQuantum::Respond,
};

#[test]
fn the_text_engine() {
    let dir = socket_dir("body");
    let requests = stand_in_at(&dir, "wg0");
    body(&TextSocket::new(&dir), "wg0", Some(QUANTUM));
    let requests = requests.lock().unwrap();
    assert!(requests.iter().any(|r| r.starts_with("set=1")));
    assert!(requests.iter().all(|r| !r.contains("replace_peers")));
    // Never more than 50 devices at a time.
    assert!(requests
        .iter()
        .all(|r| r.matches("\npublic_key=").count() <= 50));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_socket_that_hangs_is_left_after_two_seconds_and_holds_up_no_other() {
    let dir = socket_dir("hang");
    // Takes connections into its queue and never answers.
    let _silent = UnixListener::bind(dir.join("stuck.sock")).unwrap();
    let _requests = stand_in_at(&dir, "wg0");
    let engine = Arc::new(TextSocket::new(&dir));
    let other = Arc::clone(&engine);
    let started = Instant::now();
    let stuck = thread::spawn(move || other.read(&net("stuck")).unwrap_err());
    converge(engine.as_ref(), &net("wg0"), &tunnel(vec![peer(1)]), now()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    let fault = stuck.join().unwrap();
    assert_eq!(
        (fault.code, fault.kind),
        (Code::EngineStopped, Kind::NotReady)
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(4),
        "{took:?}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// 1,000 devices from nothing, one more, and a run that changes nothing.
fn budget(engine: &dyn Engine, name: &str, from_nothing: Duration) {
    let net = net(name);
    let mut want = tunnel((0..1000).map(peer).collect());
    let took = |want: &Tunnel| {
        let started = Instant::now();
        converge(engine, &net, want, now()).unwrap();
        started.elapsed()
    };
    let first = took(&want);
    want.peers.push(peer(1000));
    let one_more = took(&want);
    let nothing = took(&want);
    println!("{name}: from nothing {first:?}, one more {one_more:?}, nothing {nothing:?}");
    assert!(first < from_nothing, "{first:?}");
    assert!(one_more < Duration::from_millis(100), "{one_more:?}");
    assert!(nothing < Duration::from_millis(50), "{nothing:?}");
}

#[test]
#[ignore = "a release build's figures; engine.sh runs it"]
fn budget_text() {
    let dir = socket_dir("budget");
    let _requests = stand_in_at(&dir, "wg0");
    budget(&TextSocket::new(&dir), "wg0", Duration::from_secs(5));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "needs a kernel of its own; engine.sh runs it"]
fn budget_kernel() {
    let net = net("wgbig");
    netlink::link_add(&net).unwrap();
    budget(&Kernel::new(), "wgbig", Duration::from_secs(2));
    netlink::link_del(&net).unwrap();
}

#[test]
#[ignore = "needs a kernel of its own; engine.sh runs it"]
fn kernel_engine() {
    let net = net("wgbody");
    netlink::link_add(&net).unwrap();
    body(&Kernel::new(), "wgbody", None);
    netlink::link_del(&net).unwrap();
    // Without the interface there is nothing, and nothing can be sent.
    assert_eq!(Kernel::new().read(&net), Ok(None));
    assert!(converge(&Kernel::new(), &net, &tunnel(vec![peer(1)]), now()).is_err());
}

#[test]
#[ignore = "needs the phone that engine.sh makes"]
fn kernel_ping_goes_on_while_another_device_changes() {
    let key = |name: &str| parse_base64_key(&std::env::var(name).unwrap()).unwrap();
    let mut phone = peer(1);
    phone.key = PublicKey::new(key("PHONE_PUBLIC")).unwrap();
    phone.allowed = vec![range("10.86.12.2/32")];
    let mut want = tunnel(vec![phone, peer(2)]);
    want.key = SecretKey::new(key("SERVER_KEY"));
    let (net, engine) = (net("wg0"), Kernel::new());
    netlink::link_add(&net).unwrap();
    converge(&engine, &net, &want, now()).unwrap();
    netlink::addr_add(&net, range("10.86.12.1/24"), true).unwrap();
    netlink::link_set(&net, 1420, true).unwrap();

    let ping = |count: &str| {
        Command::new("ip")
            .args([
                "netns", "exec", "phone", "ping", "-i", "0.02", "-W", "2", "-c", count,
            ])
            .arg("10.86.12.1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    assert!(ping("2").wait().unwrap().success(), "no tunnel");
    let mut running = ping("250");
    thread::sleep(Duration::from_millis(300));
    for round in 0..20 {
        want.peers.truncate(1);
        converge(&engine, &net, &want, now()).unwrap();
        want.peers.extend((0..=round).map(|n| peer(100 + n)));
        converge(&engine, &net, &want, now()).unwrap();
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        running.try_wait().unwrap().is_none(),
        "the ping ended before the changes"
    );
    let out = running.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    assert!(out.contains(" 0% packet loss"), "{out}");
}

/// Answers each `send` with the next of its errors, and takes nothing.
struct Refusing(Mutex<Vec<(Code, Kind)>>);

impl Engine for Refusing {
    fn read(&self, _: &IfName) -> Result<Option<Seen>, Fault> {
        Ok(None)
    }
    fn send(&self, net: &IfName, _: &[Op]) -> Result<(), Fault> {
        let (code, kind) = self.0.lock().unwrap().remove(0);
        Err(Fault {
            step: Step::Devices,
            network: Some(net.clone()),
            code,
            values: Values::new(),
            kind,
        })
    }
}

#[test]
fn what_is_not_ready_is_not_tried_again_and_a_taken_port_is_named() {
    const BUSY: (Code, Kind) = (Code::EngineStopped, Kind::NotReady);
    const NO: (Code, Kind) = (Code::NotApplied, Kind::Refused);
    let run = |errors: &[(Code, Kind)]| {
        let engine = Refusing(Mutex::new(errors.to_vec()));
        let fault = converge(&engine, &net("wg0"), &tunnel(vec![peer(1)]), now()).unwrap_err();
        assert!(engine.0.lock().unwrap().is_empty(), "sent too little");
        fault
    };
    assert_eq!(run(&[BUSY]).code, Code::EngineStopped);
    // The engine goes away while the ops go one by one.
    assert_eq!(run(&[NO, BUSY]).code, Code::EngineStopped);
    // Each of the three is refused: the first is named.
    let fault = run(&[(Code::PortTaken, Kind::Refused), NO, NO, NO]);
    assert_eq!(fault.code, Code::NotApplied);
    let taken = (Code::PortTaken, Kind::Refused);
    let fault = run(&[NO, NO, taken, NO]);
    assert_eq!(fault.code, Code::NotApplied);

    // Alone: not sent twice.
    let engine = Refusing(Mutex::new(vec![taken]));
    let mut alone = tunnel(Vec::new());
    alone.port = 7;
    let seen = Seen {
        key: alone.key.public().unwrap(),
        port: 1,
        policy: None,
        peers: Vec::new(),
    };
    let fault = converge(&There(seen, engine), &net("wg0"), &alone, now()).unwrap_err();
    assert_eq!(fault.code, Code::PortTaken);
    assert_eq!(fault.values["port"], Value::Number(7));
}

/// The same with an interface that is there.
struct There(Seen, Refusing);

impl Engine for There {
    fn read(&self, _: &IfName) -> Result<Option<Seen>, Fault> {
        Ok(Some(self.0.clone()))
    }
    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        self.1.send(net, ops)
    }
}

/// Takes what it is sent and is gone when it is read again.
struct Gone(Mutex<Option<Seen>>);

impl Engine for Gone {
    fn read(&self, _: &IfName) -> Result<Option<Seen>, Fault> {
        Ok(self.0.lock().unwrap().take())
    }
    fn send(&self, _: &IfName, _: &[Op]) -> Result<(), Fault> {
        Ok(())
    }
}

// Saved and tried again, not put back: nothing was refused.
#[test]
fn an_engine_that_is_gone_after_the_write_is_not_ready() {
    let want = tunnel(vec![peer(1)]);
    let there = Seen {
        key: want.key.public().unwrap(),
        port: want.port,
        policy: None,
        peers: Vec::new(),
    };
    for before in [None, Some(there)] {
        let fault = converge(&Gone(Mutex::new(before)), &net("wg0"), &want, now()).unwrap_err();
        assert_eq!(
            (fault.code, fault.kind),
            (Code::EngineStopped, Kind::NotReady)
        );
    }
}

/// Says that all went well and takes nothing.
struct Deaf(Seen);

impl Engine for Deaf {
    fn read(&self, _: &IfName) -> Result<Option<Seen>, Fault> {
        Ok(Some(self.0.clone()))
    }
    fn send(&self, _: &IfName, _: &[Op]) -> Result<(), Fault> {
        Ok(())
    }
}

#[test]
fn a_write_that_did_not_take_is_not_done_and_the_device_is_named() {
    let empty = tunnel(Vec::new());
    let mut there = Seen {
        key: empty.key.public().unwrap(),
        port: empty.port,
        policy: None,
        peers: Vec::new(),
    };
    let check = |there: &Seen, want: &Tunnel| {
        let fault = converge(&Deaf(there.clone()), &net("wg0"), want, now()).unwrap_err();
        assert_eq!((fault.code, fault.kind), (Code::NotApplied, Kind::Refused));
        assert_eq!(fault.values["device"], Value::Text(public(1).to_string()));
    };
    // One that should be there, then one that should be gone.
    check(&there, &tunnel(vec![peer(1)]));
    there.peers.push(wgrest_core::tunnel::SeenPeer {
        peer: peer(1),
        handshake: None,
        rx: 0,
        tx: 0,
        quantum: None,
    });
    check(&there, &empty);
}

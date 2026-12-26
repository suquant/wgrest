//! fvpnq: the text socket of userspace WireGuard. A request is built whole, written at once and
//! the connection closed; a device is written whole, for what is left out is lost there, and
//! nothing ever replaces all devices.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use zeroize::Zeroizing;

use wgrest_core::code::{Code, Values};
use wgrest_core::model::IfName;
use wgrest_core::tunnel::{
    IpNet, Obfuscation, Op, Peer, PostQuantum, PublicKey, QuantumPolicy, SecretKey, Seen, SeenPeer,
};
use wgrest_core::wire::{Fault, Kind, Step};

use crate::kernel::{Keys, BATCH};
use crate::netlink;
use crate::seams::Engine;

/// How long an engine has for one request.
const LIMIT: Duration = Duration::from_secs(2);
/// No reply is longer: 1,000 devices take under 2 MiB.
const MOST: usize = 16 << 20;

const OBFUSCATION: [(Obfuscation, &str); 3] = [
    (Obfuscation::Off, "off"),
    (Obfuscation::Auto, "auto"),
    (Obfuscation::Required, "required"),
];
const POST_QUANTUM: [(PostQuantum, &str); 3] = [
    (PostQuantum::Off, "off"),
    (PostQuantum::Respond, "respond"),
    (PostQuantum::Require, "require"),
];

/// fvpnq, over `<dir>/<net>.sock`.
#[derive(Debug)]
pub struct TextSocket {
    /// Where the sockets are.
    pub dir: PathBuf,
    keys: Keys,
    /// Requests that were given up, by their socket, as long as their threads live.
    given_up: Mutex<BTreeMap<PathBuf, Weak<()>>>,
}

fn hex(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        for half in [byte >> 4, byte & 15] {
            out.push(char::from_digit(half.into(), 16).unwrap_or('0'));
        }
    }
    out
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut digits = text.chars().map(|c| c.to_digit(16));
    let mut out = [0; 32];
    for byte in &mut out {
        *byte = u8::try_from(digits.next()?? * 16 + digits.next()??).ok()?;
    }
    digits.next().is_none().then_some(out)
}

fn line(out: &mut String, name: &str, value: &str) {
    out.push_str(name);
    out.push('=');
    out.push_str(value);
    out.push('\n');
}

fn word<T: PartialEq + Copy>(words: &[(T, &'static str)], value: T) -> &'static str {
    words.iter().find(|w| w.0 == value).map_or("", |w| w.1)
}

fn put(out: &mut String, peer: &Peer) {
    line(out, "public_key", &hex(peer.key.bytes()));
    line(out, "replace_allowed_ips", "true");
    if let Some(shared) = &peer.shared {
        line(out, "preshared_key", &hex(shared.expose()));
    }
    if let Some(endpoint) = peer.endpoint {
        line(out, "endpoint", &endpoint.to_string());
    }
    let keepalive = peer.keepalive.to_string();
    line(out, "persistent_keepalive_interval", &keepalive);
    // Without this `fv` takes a device that has an address for one it dials, and answers it
    // from another port: a stock WireGuard device follows there and is lost at the next
    // restart. `fv run` writes the same line for every device of its file.
    line(out, "port_rotation_interval", "off");
    for range in &peer.allowed {
        line(out, "allowed_ip", &range.to_string());
    }
}

/// The set requests for the ops: the settings in the first, then 50 devices in each.
fn requests(ops: &[Op]) -> Vec<Zeroizing<String>> {
    let start = || Zeroizing::new("set=1\n".to_owned());
    let mut out = Vec::new();
    let mut request = start();
    let mut devices = 0;
    // The settings have to stand before the first device.
    for op in ops {
        match op {
            Op::Key(key) => line(&mut request, "private_key", &hex(key.expose())),
            Op::Port(port) => line(&mut request, "listen_port", &port.to_string()),
            Op::Policy(policy) => {
                let value = word(&OBFUSCATION, policy.obfuscation);
                line(&mut request, "obfuscation", value);
                let value = word(&POST_QUANTUM, policy.post_quantum);
                line(&mut request, "pq_psk", value);
            }
            Op::Put(_) | Op::Drop(_) => {}
        }
    }
    for op in ops {
        if !matches!(op, Op::Put(_) | Op::Drop(_)) {
            continue;
        }
        if devices == BATCH {
            out.push(std::mem::replace(&mut request, start()));
            devices = 0;
        }
        devices += 1;
        match op {
            Op::Put(peer) => put(&mut request, peer),
            Op::Drop(key) => {
                line(&mut request, "public_key", &hex(key.bytes()));
                line(&mut request, "remove", "true");
            }
            _ => {}
        }
    }
    out.push(request);
    for request in &mut out {
        request.push('\n');
    }
    out
}

fn talk(path: &Path, request: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_write_timeout(Some(LIMIT))?;
    stream.set_read_timeout(Some(LIMIT))?;
    // An engine that refuses closes before it has read all, and its answer still counts.
    let wrote = stream.write_all(request);
    let mut reply = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0; 4096]);
    while !reply.ends_with(b"\n\n") {
        match stream.read(chunk.as_mut_slice()) {
            Ok(0) => break,
            Ok(got) if reply.len() + got <= MOST => {
                reply.extend_from_slice(chunk.get(..got).unwrap_or_default());
            }
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(wrote.err().unwrap_or(e)),
        }
    }
    Ok(reply)
}

/// The number at the end of a reply; a reply without it was cut.
fn errno(reply: &str) -> io::Result<i32> {
    reply
        .strip_suffix("\n\n")
        .and_then(|r| r.rsplit('\n').next())
        .and_then(|l| l.strip_prefix("errno="))
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// The device as a reply says it is; none without a key. Lines we do not know are skipped.
fn parse(keys: &Keys, reply: &str) -> Option<Seen> {
    let mut key = None;
    let (mut port, mut obfuscation, mut post_quantum) =
        (0, Some(Obfuscation::Off), Some(PostQuantum::Off));
    let mut peers: Vec<SeenPeer> = Vec::new();
    // False after a device that is not one of ours, so that its lines go to none.
    let mut ours = false;
    for (name, value) in reply.lines().filter_map(|l| l.split_once('=')) {
        match name {
            "private_key" => {
                key = unhex(value).and_then(|k| SecretKey::new(k).public().ok());
                continue;
            }
            "own_public_key" => {
                key = key.or_else(|| unhex(value).and_then(|k| keys.public(k)));
                continue;
            }
            "listen_port" => port = value.parse().unwrap_or(0),
            "obfuscation" => obfuscation = OBFUSCATION.iter().find(|w| w.1 == value).map(|w| w.0),
            "pq_psk" => post_quantum = POST_QUANTUM.iter().find(|w| w.1 == value).map(|w| w.0),
            "public_key" => {
                let device: Option<PublicKey> = unhex(value).and_then(|k| keys.public(k));
                ours = device.is_some();
                peers.extend(device.map(|key| SeenPeer {
                    peer: Peer {
                        key,
                        shared: None,
                        allowed: Vec::new(),
                        endpoint: None,
                        keepalive: 0,
                    },
                    handshake: None,
                    rx: 0,
                    tx: 0,
                    quantum: None,
                }));
                continue;
            }
            _ => {}
        }
        let Some(seen) = peers.last_mut().filter(|_| ours) else {
            continue;
        };
        match name {
            "preshared_key" => {
                seen.peer.shared = unhex(value).filter(|k| *k != [0; 32]).map(SecretKey::new);
            }
            "allowed_ip" => seen.peer.allowed.extend(value.parse::<IpNet>().ok()),
            "endpoint" => seen.peer.endpoint = value.parse().ok(),
            "persistent_keepalive_interval" => seen.peer.keepalive = value.parse().unwrap_or(0),
            "last_handshake_time_sec" => seen.handshake = value.parse().ok().filter(|s| *s != 0),
            // `off`, `pending`, `unsupported` and `failed` are all sessions without it.
            "pq_state" => seen.quantum = Some(value == "on"),
            "rx_bytes" => seen.rx = value.parse().unwrap_or(0),
            "tx_bytes" => seen.tx = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    let policy = obfuscation
        .zip(post_quantum)
        .map(|(obfuscation, post_quantum)| QuantumPolicy {
            obfuscation,
            post_quantum,
        });
    key.map(|key| Seen {
        key,
        port,
        policy,
        peers,
    })
}

pub(crate) fn stopped(net: &IfName) -> Fault {
    Fault {
        step: Step::Devices,
        network: Some(net.clone()),
        code: Code::EngineStopped,
        values: Values::new(),
        kind: Kind::NotReady,
    }
}

impl TextSocket {
    /// The engine whose sockets are in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            keys: Keys::default(),
            given_up: Mutex::default(),
        }
    }

    /// One request and its reply within 2 s, connecting included, which has no limit of its own.
    /// The thread of a request that is given up ends with its own limits or with the engine;
    /// until then no other is started for that socket, so an engine that hangs for days holds
    /// one thread and not one more at every run.
    fn exchange(
        &self,
        path: PathBuf,
        request: Zeroizing<String>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let given_up = || self.given_up.lock().unwrap_or_else(PoisonError::into_inner);
        if given_up().get(&path).is_some_and(|t| t.strong_count() > 0) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let lives = Arc::new(());
        let thread_lives = Arc::downgrade(&lives);
        let (done, wait) = mpsc::sync_channel(1);
        let socket = path.clone();
        thread::spawn(move || {
            let _lives = lives;
            done.send(talk(&socket, request.as_bytes()))
        });
        wait.recv_timeout(LIMIT).unwrap_or_else(|_| {
            given_up().insert(path, thread_lives);
            Err(io::ErrorKind::TimedOut.into())
        })
    }

    /// Sends one request; returns the reply if it says that all went well.
    fn ask(
        &self,
        net: &IfName,
        request: Zeroizing<String>,
    ) -> Result<Zeroizing<String>, io::Error> {
        let reply = self.exchange(self.dir.join(format!("{net}.sock")), request)?;
        let text = std::str::from_utf8(&reply).map_err(|_| io::ErrorKind::InvalidData)?;
        match errno(text)? {
            0 => Ok(Zeroizing::new(text.to_owned())),
            number => Err(io::Error::from_raw_os_error(number)),
        }
    }

    fn fault(net: &IfName, error: &io::Error) -> Fault {
        match error.raw_os_error() {
            // The engine's own numbers are refusals; a socket that is not there is not.
            Some(number) if number == libc::EINVAL || number == libc::EADDRINUSE => {
                netlink::fault(Step::Devices, net, error)
            }
            Some(number) if number == libc::EIO || number == libc::EPERM => {
                netlink::fault(Step::Devices, net, error)
            }
            _ => stopped(net),
        }
    }
}

impl Engine for TextSocket {
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault> {
        match self.ask(net, Zeroizing::new("get=1\n\n".to_owned())) {
            Ok(reply) => Ok(parse(&self.keys, &reply)),
            // No socket, or one that nobody listens on: there is no interface.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(Self::fault(net, &e)),
        }
    }

    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        for request in requests(ops) {
            self.ask(net, request).map_err(|e| Self::fault(net, &e))?;
        }
        Ok(())
    }
}

/// For the fuzzer: the reader of what an engine answers.
#[doc(hidden)]
pub fn fuzz(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = errno(&text);
    let _ = parse(&Keys::default(), &text);
}

#[cfg(test)]
mod tests;

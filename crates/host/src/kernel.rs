//! The kernel engine: WireGuard over generic netlink. A device is always written whole and no
//! message ever replaces all devices, so one that does not change keeps its session.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, PoisonError};

use zeroize::Zeroizing;

use wgrest_core::code::{Code, Values};
use wgrest_core::model::IfName;
use wgrest_core::tunnel::{IpNet, Op, Peer, PublicKey, SecretKey, Seen, SeenPeer};
use wgrest_core::wire::{Fault, Kind, Step};

use crate::netlink::{array, attrs, fault, talk, Msg, ACK, DUMP, GENERIC, INET, INET6};
use crate::seams::Engine;

/// How many devices go in one message.
pub(crate) const BATCH: usize = 50;
/// How many checked keys an engine remembers.
const REMEMBERED: usize = 1 << 16;

const GET: u8 = 0;
const SET: u8 = 1;

// WGDEVICE_A_*
const IFNAME: u16 = 2;
const PRIVATE_KEY: u16 = 3;
const PUBLIC_KEY: u16 = 4;
const LISTEN_PORT: u16 = 6;
const PEERS: u16 = 8;
// WGPEER_A_*
const PEER_KEY: u16 = 1;
const SHARED_KEY: u16 = 2;
const PEER_FLAGS: u16 = 3;
const ENDPOINT: u16 = 4;
const KEEPALIVE: u16 = 5;
const HANDSHAKE: u16 = 6;
const RX: u16 = 7;
const TX: u16 = 8;
const ALLOWED: u16 = 9;

const REMOVE: u32 = 1;
const REPLACE_ALLOWED: u32 = 2;

/// Keys that were found good. Finding that out costs a curve multiplication, which for 1,000
/// devices is more than a run that changes nothing may take.
#[derive(Debug, Default)]
pub(crate) struct Keys(Mutex<BTreeMap<[u8; 32], PublicKey>>);

impl Keys {
    /// The key, or none for one of low order.
    pub(crate) fn public(&self, bytes: [u8; 32]) -> Option<PublicKey> {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(key) = known.get(&bytes) {
            return Some(*key);
        }
        let key = PublicKey::new(bytes).ok()?;
        if known.len() >= REMEMBERED {
            known.clear();
        }
        known.insert(bytes, key);
        Some(key)
    }
}

/// WireGuard in the kernel, over netlink.
// ponytail: a device of a low order key that somebody added by hand is not seen, so not removed
// either; only root can add one.
#[derive(Debug, Default)]
pub struct Kernel {
    keys: Keys,
}

impl Kernel {
    /// The engine.
    pub fn new() -> Self {
        Self::default()
    }
}

fn request(family: u16, net: &IfName, command: u8, flags: u16) -> Msg {
    // The generic header: command and version 1.
    let mut msg = Msg::new(family, flags, &[command, 1, 0, 0]);
    msg.attr(IFNAME, &[net.as_str().as_bytes(), &[0]].concat());
    msg
}

fn family() -> io::Result<u16> {
    // GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_NAME.
    let mut msg = Msg::new(0x10, ACK, &[3, 1, 0, 0]);
    msg.attr(2, b"wireguard\0");
    for reply in talk(GENERIC, msg)? {
        // CTRL_ATTR_FAMILY_ID.
        let id = attrs(reply.get(4..).unwrap_or_default()).find(|a| a.0 == 1);
        if let Some(id) = id.and_then(|a| array(a.1, 0)) {
            return Ok(u16::from_ne_bytes(id));
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn sockaddr(address: SocketAddr) -> Vec<u8> {
    let (family, flow, ip) = match address.ip() {
        IpAddr::V4(a) => (INET, 0, a.octets().to_vec()),
        IpAddr::V6(a) => (INET6, 4, a.octets().to_vec()),
    };
    let mut out = u16::from(family).to_ne_bytes().to_vec();
    out.extend_from_slice(&address.port().to_be_bytes());
    out.resize(out.len() + flow, 0);
    out.extend_from_slice(&ip);
    // sockaddr_in is 16 bytes, sockaddr_in6 28.
    out.resize(if family == INET { 16 } else { 28 }, 0);
    out
}

fn parse_sockaddr(data: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes(array(data, 0)?);
    let port = u16::from_be_bytes(array(data, 2)?);
    let ip = if family == u16::from(INET) {
        IpAddr::from(array::<4>(data, 4)?)
    } else {
        IpAddr::from(array::<16>(data, 8)?)
    };
    Some(SocketAddr::new(ip, port))
}

fn put(msg: &mut Msg, peer: &Peer) {
    msg.attr(PEER_KEY, peer.key.bytes());
    msg.attr(PEER_FLAGS, &REPLACE_ALLOWED.to_ne_bytes());
    // Zeros take away a shared key that the device no longer has.
    let shared = peer.shared.as_ref().map_or(&[0; 32], SecretKey::expose);
    msg.attr(SHARED_KEY, shared);
    if let Some(endpoint) = peer.endpoint {
        msg.attr(ENDPOINT, &sockaddr(endpoint));
    }
    msg.attr(KEEPALIVE, &peer.keepalive.to_ne_bytes());
    msg.nest(ALLOWED, |msg| {
        for net in &peer.allowed {
            msg.nest(0, |msg| {
                let (family, ip) = match net.addr() {
                    IpAddr::V4(a) => (INET, a.octets().to_vec()),
                    IpAddr::V6(a) => (INET6, a.octets().to_vec()),
                };
                msg.attr(1, &u16::from(family).to_ne_bytes());
                msg.attr(2, &ip);
                msg.attr(3, &[net.prefix()]);
            });
        }
    });
}

/// The set messages for the ops: the key and port in the first, then 50 devices in each.
fn messages(family: u16, net: &IfName, ops: &[Op]) -> io::Result<Vec<Vec<u8>>> {
    let devices: Vec<&Op> = ops
        .iter()
        .filter(|op| matches!(op, Op::Put(_) | Op::Drop(_)))
        .collect();
    let mut batches: Vec<&[&Op]> = devices.chunks(BATCH).collect();
    if batches.is_empty() {
        batches.push(&[]);
    }
    let mut out = Vec::with_capacity(batches.len());
    for (number, batch) in batches.into_iter().enumerate() {
        let mut msg = request(family, net, SET, ACK);
        if number == 0 {
            for op in ops {
                match op {
                    Op::Key(key) => msg.attr(PRIVATE_KEY, key.expose()),
                    Op::Port(port) => msg.attr(LISTEN_PORT, &port.to_ne_bytes()),
                    // The kernel has no such settings.
                    Op::Policy(_) | Op::Put(_) | Op::Drop(_) => {}
                }
            }
        }
        if !batch.is_empty() {
            msg.nest(PEERS, |msg| {
                for op in batch {
                    msg.nest(0, |msg| match op {
                        Op::Put(peer) => put(msg, peer),
                        Op::Drop(key) => {
                            msg.attr(PEER_KEY, key.bytes());
                            msg.attr(PEER_FLAGS, &REMOVE.to_ne_bytes());
                        }
                        _ => {}
                    });
                }
            });
        }
        out.push(msg.finish()?);
    }
    Ok(out)
}

/// A device's answer to a read, which comes in as many messages as it needs.
#[derive(Default)]
struct Dump {
    key: Option<PublicKey>,
    port: u16,
    peers: Vec<SeenPeer>,
}

impl Dump {
    /// Takes one message without its netlink header.
    fn add(&mut self, keys: &Keys, message: &[u8]) {
        for (kind, data) in attrs(message.get(4..).unwrap_or_default()) {
            match kind {
                PUBLIC_KEY => {
                    self.key = array(data, 0).and_then(|k| keys.public(k));
                }
                LISTEN_PORT => self.port = array(data, 0).map_or(0, u16::from_ne_bytes),
                PEERS => {
                    for (_, peer) in attrs(data) {
                        self.add_peer(keys, peer);
                    }
                }
                _ => {}
            }
        }
    }

    fn add_peer(&mut self, keys: &Keys, data: &[u8]) {
        let mut key = None;
        let mut peer = (None, Vec::new(), None, 0);
        let (mut handshake, mut rx, mut tx) = (None, 0, 0);
        let number = |d| array(d, 0).map_or(0, u64::from_ne_bytes);
        for (kind, data) in attrs(data) {
            match kind {
                PEER_KEY => key = array(data, 0).and_then(|k| keys.public(k)),
                SHARED_KEY => {
                    peer.0 = array(data, 0).filter(|k| *k != [0; 32]).map(SecretKey::new);
                }
                ALLOWED => peer.1.extend(attrs(data).filter_map(|a| allowed(a.1))),
                ENDPOINT => peer.2 = parse_sockaddr(data),
                KEEPALIVE => peer.3 = array(data, 0).map_or(0, u16::from_ne_bytes),
                // Seconds and nanoseconds; zero is never.
                HANDSHAKE => handshake = Some(number(data)).filter(|s| *s != 0),
                RX => rx = number(data),
                TX => tx = number(data),
                _ => {}
            }
        }
        let Some(key) = key else {
            return;
        };
        // A device with many ranges goes over several messages and repeats its key.
        if let Some(last) = self.peers.last_mut().filter(|p| p.peer.key == key) {
            last.peer.allowed.append(&mut peer.1);
            return;
        }
        let (shared, allowed, endpoint, keepalive) = peer;
        self.peers.push(SeenPeer {
            peer: Peer {
                key,
                shared,
                allowed,
                endpoint,
                keepalive,
            },
            handshake,
            rx,
            tx,
            quantum: None,
        });
    }
}

fn allowed(data: &[u8]) -> Option<IpNet> {
    let (mut ip, mut length) = (None, None);
    for (kind, data) in attrs(data) {
        match kind {
            2 if data.len() == 4 => ip = array::<4>(data, 0).map(IpAddr::from),
            2 => ip = array::<16>(data, 0).map(IpAddr::from),
            3 => length = data.first().copied(),
            _ => {}
        }
    }
    IpNet::new(ip?, length?).ok()
}

fn read(keys: &Keys, net: &IfName) -> io::Result<Option<Seen>> {
    let dump = || {
        let replies = talk(GENERIC, request(family()?, net, GET, ACK | DUMP))?;
        let mut dump = Dump::default();
        for reply in replies {
            // It holds the private key.
            dump.add(keys, &Zeroizing::new(reply));
        }
        Ok::<_, io::Error>(dump)
    };
    match dump() {
        // An interface without a key is nobody's and counts as not there.
        Ok(Dump { key, port, peers }) => Ok(key.map(|key| Seen {
            key,
            port,
            policy: None,
            peers,
        })),
        // No such interface, or no WireGuard in the kernel yet.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENOENT)) => Ok(None),
        Err(e) => Err(e),
    }
}

impl Engine for Kernel {
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault> {
        read(&self.keys, net).map_err(|e| fault(Step::Devices, net, &e))
    }

    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault> {
        let send = || {
            let family = family()?;
            for message in messages(family, net, ops)? {
                // Built whole above; sent as it is.
                talk(GENERIC, Msg::built(message))?;
            }
            Ok(())
        };
        send().map_err(|e: io::Error| match e.raw_os_error() {
            Some(libc::ENOENT) => Fault {
                step: Step::Devices,
                network: Some(net.clone()),
                code: Code::ModuleMissing,
                values: Values::new(),
                kind: Kind::NotReady,
            },
            _ => fault(Step::Devices, net, &e),
        })
    }
}

/// For the fuzzer: the reader of what the kernel answers.
#[doc(hidden)]
pub fn fuzz(data: &[u8]) {
    Dump::default().add(&Keys::default(), data);
}

#[cfg(test)]
mod tests;

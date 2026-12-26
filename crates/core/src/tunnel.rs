//! What an engine is given and what it says back, and the shapes of the network plan.
#![deny(missing_docs)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::code::Code;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A 32-byte key as WireGuard writes it: 44 characters of base64.
pub fn base64_key(key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(44);
    for chunk in key.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            let six = (n >> (18 - 6 * i)) as usize & 63;
            out.push(if i <= chunk.len() {
                B64.get(six).map_or('=', |c| char::from(*c))
            } else {
                '='
            });
        }
    }
    out
}

/// Reads the one spelling that `base64_key` writes; anything else is refused.
pub fn parse_base64_key(text: &str) -> Result<[u8; 32], Code> {
    let body = text.strip_suffix('=').ok_or(Code::KeyInvalid)?;
    if body.len() != 43 {
        return Err(Code::KeyInvalid);
    }
    let mut key = [0u8; 32];
    let mut slots = key.iter_mut();
    let (mut bits, mut have) = (0u32, 0u32);
    for c in body.bytes() {
        let six = B64.iter().position(|b| *b == c).ok_or(Code::KeyInvalid)?;
        bits = (bits << 6 | six as u32) & 0x3fff;
        have += 6;
        if have >= 8 {
            have -= 8;
            if let Some(slot) = slots.next() {
                *slot = (bits >> have) as u8;
            }
        }
    }
    // The two bits left over must be zero, or two texts would name one key.
    if bits & 0b11 != 0 {
        return Err(Code::KeyInvalid);
    }
    Ok(key)
}

/// p - 1, p and p + 1 differ in their first byte only.
const fn near_p(first: u8) -> [u8; 32] {
    let mut point = [0xff; 32];
    point[0] = first;
    point[31] = 0x7f;
    point
}

/// The u coordinates of order 1, 2, 4 and 8, on the curve and on its twist, in every spelling.
const LOW_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    near_p(0xec),
    near_p(0xed),
    near_p(0xee),
];

/// A public key that can be used: never zero or another point of low order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// Refuses a key with which anybody could speak as its owner.
    pub fn new(bytes: [u8; 32]) -> Result<Self, Code> {
        // With a key of low order every secret gives the same shared value, zero. These are all
        // such points: to ask by multiplication costs as much as making a key, at every key read.
        let mut point = bytes;
        point[31] &= 0x7f; // as X25519 reads it
        (!LOW_ORDER.contains(&point))
            .then_some(Self(bytes))
            .ok_or(Code::KeyInvalid)
    }

    /// The raw 32 bytes.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl TryFrom<String> for PublicKey {
    type Error = Code;
    fn try_from(text: String) -> Result<Self, Code> {
        Self::new(parse_base64_key(&text)?)
    }
}

impl From<PublicKey> for String {
    fn from(key: PublicKey) -> String {
        base64_key(&key.0)
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&base64_key(&self.0))
    }
}

/// A private or shared key. It prints as `<hidden>`, is wiped on drop and is never serialised.
#[derive(Clone)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    /// Takes the raw bytes of a key.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The secret itself, for the places that must write it down.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// The public key that belongs to this private key.
    pub fn public(&self) -> Result<PublicKey, Code> {
        let secret = x25519_dalek::StaticSecret::from(self.0);
        PublicKey::new(x25519_dalek::PublicKey::from(&secret).to_bytes())
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        // Every byte is looked at, so the time says nothing about where two keys differ.
        self.0.iter().zip(other.0).fold(0, |d, (a, b)| d | (a ^ b)) == 0
    }
}

impl Eq for SecretKey {}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// An address with a prefix length, such as `10.86.12.1/24`; the host bits are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpNet {
    addr: IpAddr,
    len: u8,
}

impl IpNet {
    /// Refuses a length longer than the address.
    pub fn new(addr: IpAddr, len: u8) -> Result<Self, Code> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if len > max {
            return Err(Code::RangeInvalid);
        }
        Ok(Self { addr, len })
    }

    /// The address as written, host bits included.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    pub fn prefix(&self) -> u8 {
        self.len
    }

    fn mask(len: u8) -> u128 {
        u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
    }

    // IPv4 sits in the high bits, so one mask serves both families.
    fn bits(addr: IpAddr) -> u128 {
        match addr {
            IpAddr::V4(a) => u128::from(u32::from(a)) << 96,
            IpAddr::V6(a) => u128::from(a),
        }
    }

    /// The same range with the host bits cleared.
    pub fn network(&self) -> Self {
        let bits = Self::bits(self.addr) & Self::mask(self.len);
        let addr = match self.addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from((bits >> 96) as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(bits)),
        };
        Self {
            addr,
            len: self.len,
        }
    }

    /// Whether the address lies in the range.
    pub fn contains(&self, addr: IpAddr) -> bool {
        self.addr.is_ipv4() == addr.is_ipv4()
            && (Self::bits(self.addr) ^ Self::bits(addr)) & Self::mask(self.len) == 0
    }

    /// Whether the two ranges share an address.
    pub fn overlaps(&self, other: &Self) -> bool {
        if self.len <= other.len {
            self.contains(other.addr)
        } else {
            other.contains(self.addr)
        }
    }
}

impl std::str::FromStr for IpNet {
    type Err = Code;
    fn from_str(text: &str) -> Result<Self, Code> {
        let (addr, len) = text.split_once('/').ok_or(Code::RangeInvalid)?;
        if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Code::RangeInvalid);
        }
        Self::new(
            addr.parse().map_err(|_| Code::RangeInvalid)?,
            len.parse().map_err(|_| Code::RangeInvalid)?,
        )
    }
}

impl TryFrom<String> for IpNet {
    type Error = Code;
    fn try_from(text: String) -> Result<Self, Code> {
        text.parse()
    }
}

impl From<IpNet> for String {
    fn from(net: IpNet) -> String {
        net.to_string()
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

crate::model::string_schema!(PublicKey, IpNet);

/// How an fvpnq engine disguises its traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Obfuscation {
    /// Plain WireGuard packets.
    Off,
    /// Disguised for those who ask for it.
    Auto,
    /// Only for those who can.
    Required,
}

/// What an fvpnq engine does about post-quantum keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostQuantum {
    /// Classic sessions only.
    Off,
    /// Takes part when the device asks.
    Respond,
    /// No user bytes without it.
    Require,
}

/// The settings that only fvpnq has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuantumPolicy {
    /// Changes in place.
    pub obfuscation: Obfuscation,
    /// Counts only for devices put after it.
    pub post_quantum: PostQuantum,
}

/// A network as the engine should have it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    /// The server's private key.
    pub key: SecretKey,
    /// The UDP port it listens on.
    pub port: u16,
    /// Set for fvpnq, none for the kernel.
    pub policy: Option<QuantumPolicy>,
    /// Every device that may connect, and no other.
    pub peers: Vec<Peer>,
}

/// One device as the engine knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The device's public key.
    pub key: PublicKey,
    /// The shared key of an adopted device.
    pub shared: Option<SecretKey>,
    /// The addresses it may use and receives.
    pub allowed: Vec<IpNet>,
    /// Where to reach it, for sites and exits.
    pub endpoint: Option<SocketAddr>,
    /// Seconds between keepalives; 0 is none.
    pub keepalive: u16,
}

/// A network as the engine says it is now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The public key of the key it holds.
    pub key: PublicKey,
    /// The port it listens on.
    pub port: u16,
    /// What an fvpnq engine reports of its settings.
    pub policy: Option<QuantumPolicy>,
    /// The devices it has.
    pub peers: Vec<SeenPeer>,
}

/// One device as the engine reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenPeer {
    /// What was set.
    pub peer: Peer,
    /// Unix time of the last handshake; none if there was never one.
    pub handshake: Option<u64>,
    /// Bytes received from the device.
    pub rx: u64,
    /// Bytes sent to the device.
    pub tx: u64,
    /// Whether the session is post-quantum, where the engine says.
    pub quantum: Option<bool>,
}

/// One thing to send to an engine. There is no way to say "replace all peers".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Set the server's private key.
    Key(SecretKey),
    /// Set the port.
    Port(u16),
    /// Set the fvpnq settings.
    Policy(QuantumPolicy),
    /// Add or change one device, always whole.
    Put(Peer),
    /// Remove one device.
    Drop(PublicKey),
}

/// The time, passed in: nothing in this crate reads a clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Now {
    /// Unix seconds by the wall clock.
    pub wall: u64,
    /// Time since boot, which no clock change moves.
    pub boot: Duration,
}

/// Which addresses a rule or route is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// One `ip rule` of ours. It carries protocol 119.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The address family.
    pub family: Family,
    /// The preference.
    pub pref: u32,
    /// Incoming interface.
    pub iif: Option<String>,
    /// Outgoing interface.
    pub oif: Option<String>,
    /// Source range: a device's address, or the LAN behind a site.
    pub from: Option<IpNet>,
    /// Destination address.
    pub to: Option<IpAddr>,
    /// The table to look up; 254 is main. With 0 the packet is dropped and nobody is told.
    pub table: u32,
    /// Ignore routes of this prefix length or shorter.
    pub suppress_prefix: Option<u8>,
}

/// Where a route of ours leads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Out of this interface.
    Device(String),
    /// Nowhere, answered at once.
    Unreachable,
}

/// One route of ours. It carries protocol 119.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanRoute {
    /// The table it lies in.
    pub table: u32,
    /// The destination; a default route has length 0.
    pub dest: IpNet,
    /// Where it leads.
    pub target: Target,
    /// The metric, where it matters.
    pub metric: Option<u32>,
    /// The source address for what the server itself sends this way.
    pub src: Option<IpAddr>,
}

/// The program that changes another firewall's own list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallTool {
    /// `iptables`, for Docker's chain.
    Iptables,
    /// `ip6tables`, for Docker's chain.
    Ip6tables,
    /// `ufw`.
    Ufw,
    /// `firewall-cmd`.
    FirewallCmd,
}

/// One rule of ours in another firewall, as the arguments that add it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    /// Whose list it goes into.
    pub tool: FirewallTool,
    /// The arguments; they carry the tag `wgrest`.
    pub add: Vec<String>,
}

/// One interface that is ours, with what it is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanLink {
    /// Its name.
    pub name: String,
    /// Its addresses with their lengths.
    pub addresses: Vec<IpNet>,
    /// Its MTU.
    pub mtu: u32,
    /// Whether an address brings a route for its range. An exit's does not, so that a
    /// provider's range never enters the main table.
    pub range_route: bool,
}

/// Everything the kernel and its neighbours should have for a state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetPlan {
    /// Interfaces and their addresses.
    pub links: Vec<PlanLink>,
    /// Policy rules.
    pub rules: Vec<Rule>,
    /// Routes.
    pub routes: Vec<PlanRoute>,
    /// The whole nft text for `nft -f -`.
    pub nft: String,
    /// Settings under `/proc/sys`, as name and value.
    pub sysctls: Vec<(String, String)>,
    /// Rules in other firewalls.
    pub neighbours: Vec<Neighbour>,
}

#[cfg(test)]
mod tests;

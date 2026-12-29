//! What is known of the machine: facts, readings and faults. All arguments, never fetched here.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::AppsLive;
use super::RefusedChange;
use crate::code::{Code, Values};
use crate::model::{DeviceId, ExitId, Hash, HostFile, IfName, Location};
use crate::tunnel::{IpNet, Now, PublicKey, Seen};

/// Where a fault happened. The first eight are the steps of the routine, in its order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// The nft table.
    Guard,
    /// Exit tables and rules.
    Policy,
    /// The interface or its unit.
    Link,
    /// Addresses, MTU, up.
    Address,
    /// Key, port and devices.
    Devices,
    /// Routes of sites and exits.
    Routes,
    /// Rules in other firewalls.
    OtherFirewalls,
    /// Forwarding.
    Forwarding,
    /// Writing the state.
    Save,
    /// An exit.
    Exit,
    /// The dashboard's sockets and certificate.
    Listen,
    /// The clock.
    Clock,
}

/// What happens to a change that met a fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The content was refused: the saved state is put back.
    Refused,
    /// The machine is not ready: the change is saved and tried again.
    NotReady,
}

/// The machine's fault. It becomes an entry in `live.faults`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Where.
    pub step: Step,
    /// Which network, if one.
    pub network: Option<IfName>,
    /// What.
    pub code: Code,
    /// What the sentence shows.
    pub values: Values,
    /// Put back, or saved and tried again.
    pub kind: Kind,
}

impl Fault {
    /// A fault of a part that is not ready.
    pub fn not_ready(step: Step) -> Self {
        Self {
            step,
            network: None,
            code: Code::NotReady,
            values: Values::new(),
            kind: Kind::NotReady,
        }
    }
}

/// A fault that stands, with its age.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The fault.
    pub fault: Fault,
    /// Unix time it was first seen.
    pub since: u64,
    /// Unix time of the next try.
    pub retry_at: Option<u64>,
}

/// The way the person who asks reaches the server, which decides what can cut them off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WayIn {
    /// The shell, loopback or a proxy that sends no address: every network and every address.
    Local,
    /// Through the VPN, from this device.
    Network(IfName, DeviceId),
    /// From this address.
    Address(IpAddr),
}

/// What `change` needs beside the state and the change.
#[derive(Clone)]
pub struct Ctx {
    /// The time.
    pub now: Now,
    /// Whether the wall clock can be trusted.
    pub clock_ok: bool,
    /// The hosting company's file.
    pub host: HostFile,
    /// Fresh random bytes for ids, keys, ranges and links.
    pub random: [u8; 64],
    /// The machine's links and routes, for clashes and free ranges.
    pub facts: Facts,
    /// How the person who asks reaches the server.
    pub way_in: WayIn,
    /// What is known of ForestVPN's engine and ForestVPN here.
    pub forestvpn: ForestVpnCtx,
    /// SHA-256 of the one code or token that this change hands out. The keeper makes the code
    /// first and shows it; `change` stores the hash and never sees the code.
    pub secret: Hash,
    /// The names that have a WireGuard file, ours or not: "Add network" takes none of them,
    /// nor the name of an interface in `facts`.
    pub files: Vec<IfName>,
    /// The ports of the files that are not ours: "Add network" picks none of them.
    pub ports: Vec<u16>,
}

/// What `change` has to know about the engine and ForestVPN, from the keeper's last reading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForestVpnCtx {
    /// This machine can be an exit for the apps.
    pub apps_possible: bool,
    /// ForestVPN's router package owns the routing.
    pub openwrt: bool,
    /// ForestVPN's engine is installed.
    pub engine: bool,
    /// An account is linked.
    pub linked: bool,
    /// The plan is Free.
    pub free: bool,
}

/// What the machine is like.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// Its interfaces.
    pub links: Vec<LinkFact>,
    /// The routes of all tables.
    pub routes: Vec<RouteFact>,
    /// The settings under `/proc/sys` that matter, by name.
    pub sysctls: BTreeMap<String, String>,
    /// Other firewalls that can drop our traffic.
    pub firewalls: Vec<FirewallFound>,
    /// Whether we run in a container.
    pub container: bool,
    /// The number of the user that web runs as, for the rule that names it.
    pub web_user: Option<u32>,
    /// An OpenWrt router: NAT and forwarding are fw4's.
    pub openwrt: bool,
    /// A kernel without IPv6, as one started with `ipv6.disable=1`.
    pub no_ipv6: bool,
}

/// One interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkFact {
    /// Its name.
    pub name: String,
    /// Whether it is up.
    pub up: bool,
    /// Its addresses with their lengths.
    pub addresses: Vec<IpNet>,
    /// Its MTU.
    pub mtu: u32,
    /// A bridge: with no default route through it, containers or machines that nobody
    /// published sit behind it.
    pub bridge: bool,
}

/// One route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteFact {
    /// The destination; a default route has length 0.
    pub dest: IpNet,
    /// The interface.
    pub device: String,
    /// The next hop.
    pub gateway: Option<IpAddr>,
    /// The table; 254 is main.
    pub table: u32,
    /// Who made it; ours is 119.
    pub protocol: u8,
    /// Its metric: of two default routes the lower one is the uplink.
    pub metric: u32,
}

/// Another firewall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallFound {
    /// Docker's `DOCKER-USER` chain exists.
    Docker {
        /// Also for IPv6.
        ipv6: bool,
    },
    /// ufw is active.
    Ufw,
    /// firewalld runs.
    Firewalld {
        /// The uplink's zone.
        zone: String,
    },
    /// Another forward or input chain with policy drop.
    Drop {
        /// Its table.
        table: String,
        /// Its chain.
        chain: String,
    },
}

/// What was read from engines, exits and counters; `live` judges it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Readings {
    /// The last answer of each network's engine.
    pub engines: BTreeMap<IfName, EngineReading>,
    /// What is known of each exit in use.
    pub exits: BTreeMap<ExitId, ExitReading>,
    /// The faults that stand.
    pub faults: Vec<Standing>,
    /// The state of the app switch; `live` copies it and derives nothing from it.
    pub apps: Option<AppsLive>,
    /// What the engine says of itself, also when only the apps are on.
    pub forestvpn: Option<ExitStatus>,
    /// Traffic of each device, kept in memory only.
    pub traffic: BTreeMap<PublicKey, Traffic>,
    /// Unix time a packet last arrived at each network's port.
    pub arrived: BTreeMap<IfName, u64>,
    /// The server has no default route or no internet.
    pub offline: bool,
}

/// An engine's last answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineReading {
    /// What it said; none if the interface does not exist.
    pub seen: Option<Seen>,
    /// How old the answer is.
    pub age: Duration,
}

/// One device's traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Bytes per second to the device.
    pub down: u64,
    /// Bytes per second from the device.
    pub up: u64,
    /// Bytes in the last 24 hours.
    pub day: u64,
    /// Unix time bytes last came from it. On fvpnq a device is online only if that is after
    /// its last handshake.
    pub heard: Option<u64>,
    /// Its source address while it is connected.
    pub from: Option<IpAddr>,
}

/// What is known of one exit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitReading {
    /// The last probe that was answered.
    pub answered: Option<Probe>,
    /// Probes without an answer since then.
    pub misses: u32,
    /// Unix time of the first of them.
    pub silent_since: Option<u64>,
    /// What the ForestVPN engine says of itself.
    pub status: Option<ExitStatus>,
    /// Its devices leave from the server's own address meanwhile.
    pub fallen: bool,
}

/// Whom a probe asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitTarget {
    /// The interface the question is bound to.
    pub interface: IfName,
    /// The exit's resolver.
    pub resolver: Ipv4Addr,
}

/// The result of one DNS question through an exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    /// Unix time of the question.
    pub at: u64,
    /// How long the answer took; none if none came.
    pub took: Option<Duration>,
}

/// The ForestVPN engine's own words about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitStatus {
    /// Its state.
    pub state: EngineState,
    /// Why, in its codes such as `cp.quota_exceeded`.
    pub reason: Option<String>,
    /// Unix time the refusal ends.
    pub until: Option<u64>,
    /// The plan.
    pub tier: Option<Tier>,
    /// The chosen place.
    pub location: Option<Location>,
    /// The city in use.
    pub city: Option<String>,
    /// An account is linked.
    pub linked: bool,
    /// The change of place that was refused.
    pub refused_change: Option<RefusedChange>,
}

/// The states of the ForestVPN engine. They only explain; a probe decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineState {
    /// It does not run.
    NotRunning,
    /// It is connecting.
    Connecting,
    /// It lost the connection and tries again.
    Reconnecting,
    /// It says it is connected.
    Connected,
    /// It waits for the server's internet.
    WaitingNetwork,
    /// Paused or stopped here.
    StoppedLocal,
    /// ForestVPN refused it.
    StoppedRefused,
    /// A word this build does not know.
    Unknown,
}

/// The ForestVPN plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Without an account.
    Free,
    /// With one.
    Premium,
}

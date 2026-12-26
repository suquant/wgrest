//! What lies behind the server: for each exit in use the way of its devices' packets, the exit
//! itself, their resolver and the largest packet.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use wgrest_core::code::{Code, Value};
use wgrest_core::model::{
    Admission, Device, DeviceDns, Exit, ExitRef, IfName, Network, ServerDns, State,
};
use wgrest_core::netplan::{exit_interface, exit_resolver};
use wgrest_core::wire::{CheckName, CheckResult, Facts};

use super::tools::{largest, ping};
use super::{broken, text, values, Seen, Steps};
use crate::probe;

/// Addresses of the internet that are nobody's: they stand for all of it in a question for a
/// route, and nothing is sent there.
const SOMEWHERE4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SOMEWHERE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1);

struct Way {
    exit: ExitRef,
    name: String,
    /// The exit's interface; none for the server's own way.
    interface: Option<String>,
    /// Who is asked whether the exit works, and how large a packet may be.
    probe: Option<Ipv4Addr>,
    /// Who answers the devices' questions, and the interface by which they are asked.
    resolver: Option<Ipv4Addr>,
    asked_by: Option<String>,
    /// The packets of devices that have to leave by the exit: in by, from, to.
    led: Vec<(IfName, IpAddr, IpAddr)>,
    mtu: u16,
}

impl Way {
    /// The exit answers us even if no device's packet is led to it: our own question is bound
    /// to its interface.
    fn is_led(&self, seen: &Seen) -> bool {
        self.led
            .iter()
            .all(|(net, from, to)| (seen.way)(*to, *from, net) == self.interface)
    }
}

type On<'a> = (&'a Network, &'a Device);

/// The packets of a device on this exit that show whether the rules lead there.
fn led(state: &State, exit: &Exit, (net, device): On<'_>) -> Vec<(IfName, IpAddr, IpAddr)> {
    let mut out = Vec::new();
    if let Some(from) = device.address4 {
        for to in [SOMEWHERE4, exit_resolver(state, exit)] {
            out.push((net.name.clone(), from.into(), to.into()));
        }
    }
    let six = matches!(exit, Exit::File { file, .. }
        if file.addresses.iter().any(|a| a.addr().is_ipv6()));
    if let Some(from) = device.address6.filter(|_| six && state.server.ipv6) {
        out.push((net.name.clone(), from.into(), SOMEWHERE6.into()));
    }
    out
}

/// The way through `exit` of these devices, of which one may have chosen its resolver.
fn way(
    state: &State,
    net: &Network,
    exit: ExitRef,
    devices: &[On<'_>],
    chosen: DeviceDns,
    facts: &Facts,
    seen: &Seen,
) -> Way {
    let found = match exit {
        ExitRef::Direct => None,
        ExitRef::Via(id) => state.exits.iter().find(|e| e.id() == id),
    };
    let interface = found.map(|e| exit_interface(e.id()));
    let own = found.map(|e| exit_resolver(state, e));
    // A resolver on this machine is asked at its address in the tunnel.
    let here = match net.address4.addr() {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    };
    let server = match state.server.dns {
        ServerDns::Address(a) => Some(a),
        ServerDns::Server => None,
    };
    let resolver = match chosen {
        DeviceDns::Address(a) => Some(a),
        DeviceDns::Server => here,
        DeviceDns::Auto => own.or(server).or(here),
    };
    // One that the device chose may be on the LAN: it is asked the way the device's packet goes.
    let by_exit = |to: Ipv4Addr| {
        let from = devices.first().and_then(|(_, d)| d.address4);
        Some(to) == own
            || from.is_some_and(|from| (seen.way)(to.into(), from.into(), &net.name) == interface)
    };
    Way {
        exit,
        name: match found {
            Some(Exit::File { name, .. }) => name.to_string(),
            _ => "ForestVPN".to_owned(),
        },
        probe: own.or(server),
        asked_by: interface.clone().filter(|_| resolver.is_some_and(by_exit)),
        resolver,
        interface,
        led: found.map_or_else(Vec::new, |e| {
            devices.iter().flat_map(|on| led(state, e, *on)).collect()
        }),
        mtu: wgrest_core::change::mtu(net, facts),
    }
}

/// The way of the device that was asked about, or that of each exit in use and of the server.
fn ways(
    state: &State,
    nets: &[&Network],
    device: Option<&Device>,
    facts: &Facts,
    seen: &Seen,
) -> Vec<Way> {
    let Some(first) = nets.first() else {
        return Vec::new();
    };
    // One that may not connect has no rules, which is no fault.
    let all: Vec<On> = nets
        .iter()
        .flat_map(|n| n.devices.iter().map(move |d| (*n, d)))
        .filter(|(_, d)| device.is_none_or(|one| one.id == d.id))
        .filter(|(_, d)| matches!(d.admission, Admission::Active(_)))
        .collect();
    let mut used: Vec<ExitRef> = match device {
        Some(one) => vec![one.exit],
        None => all.iter().map(|(_, d)| d.exit).collect(),
    };
    if device.is_none() {
        used.push(ExitRef::Direct);
    }
    used.sort_unstable();
    used.dedup();
    let chosen = device.map_or(DeviceDns::Auto, |d| d.dns);
    used.into_iter()
        .map(|exit| {
            let on: Vec<On> = all
                .iter()
                .filter(|(_, d)| d.exit == exit)
                .copied()
                .collect();
            way(state, first, exit, &on, chosen, facts, seen)
        })
        .collect()
}

fn large_packets(way: &Way, patience: Duration) -> CheckResult {
    let Some(to) = way.probe else {
        return CheckResult::NotTested;
    };
    let passes = |size| ping(to, way.interface.as_deref(), size, patience) == Some(true);
    let bytes = |size: u16| values([("bytes", Value::Number(size.into()))]);
    // No answer to a small one says nothing about large ones.
    if !passes(84) {
        CheckResult::NotTested
    } else if passes(way.mtu) {
        CheckResult::Fine {
            values: bytes(way.mtu),
        }
    } else {
        CheckResult::Warn {
            code: Code::LargePacketsLost,
            values: bytes(largest(84, way.mtu, passes)),
        }
    }
}

fn took(time: Duration) -> CheckResult {
    let ms = u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
    CheckResult::Fine {
        values: values([("ms", Value::Number(ms))]),
    }
}

/// The steps of every way: the exit, DNS, large packets.
pub(super) fn walk(
    steps: &mut Steps<'_>,
    state: &State,
    nets: &[&Network],
    device: Option<&Device>,
    facts: &Facts,
    seen: &Seen,
) {
    let ask = |to: Ipv4Addr, by: &Option<String>| {
        probe::ask(SocketAddr::from((to, 53)), by.as_deref(), seen.patience)
    };
    // Without a default route no exit can work: it is the server's own line. Every question here
    // goes over IPv4.
    let online = facts
        .routes
        .iter()
        .any(|r| r.table == 254 && r.dest.prefix() == 0 && r.dest.addr().is_ipv4());
    let silent = |code, value| {
        if !online {
            broken(Code::ServerOffline, [])
        } else {
            broken(code, [value])
        }
    };
    for way in ways(state, nets, device, facts, seen) {
        let exit = Some(way.exit);
        let mut answered = None;
        let through = way.interface.is_none()
            || steps.add(CheckName::Exit, exit, true, || {
                // The exit is asked at its own resolver, whatever the device chose.
                answered = way.probe.and_then(|to| ask(to, &way.interface));
                match answered {
                    Some(_) if !way.is_led(seen) => broken(Code::KeptRemoving, []),
                    Some(time) => took(time),
                    None => silent(Code::ExitNoAnswer, ("name", text(&way.name))),
                }
            });
        steps.add(CheckName::Dns, exit, through, || {
            let Some(resolver) = way.resolver else {
                return CheckResult::NotTested;
            };
            let same = way.resolver == way.probe && way.asked_by == way.interface;
            let time = answered.filter(|_| same);
            match time.or_else(|| ask(resolver, &way.asked_by)) {
                Some(time) => took(time),
                None => silent(Code::DnsNoAnswer, ("resolver", text(resolver))),
            }
        });
        steps.add(CheckName::LargePackets, exit, through, || {
            large_packets(&way, seen.patience)
        });
    }
}

//! State and facts to rules, routes, nft text, settings under `/proc/sys` and the rules in other
//! firewalls. Pure: what a device's end date or a silent exit changes is in the state that is
//! passed in.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};

use crate::change::{mtu, route_allowed};
use crate::model::{
    Admission, Device, DeviceDns, Exit, ExitId, ExitNumber, ExitRef, Network, Server, ServerDns,
    State,
};
use crate::tunnel::{Family, IpNet, NetPlan, PlanLink, PlanRoute, Rule, Target};
use crate::wire::{Facts, RouteFact};

mod known;
mod neighbours;
mod nft;

pub use neighbours::neighbours;

/// The interface of the ForestVPN exit, which `fv` makes.
pub const FORESTVPN_INTERFACE: &str = "fvpn0";
/// The routing table of the ForestVPN exit.
pub const FORESTVPN_TABLE: u32 = 7100;
/// The resolver behind the ForestVPN exit.
pub const FORESTVPN_RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 53);
/// The addresses of app devices, which `fv` hands out.
const APPS4: &str = "100.80.0.0/12";
const APPS6: &str = "fd32:8e7a:a6e0::/48";

const MAIN: u32 = 254;
const LAST: u32 = u32::MAX;

/// The interface of an exit.
pub fn exit_interface(id: ExitId) -> String {
    match id {
        ExitId::ForestVpn => FORESTVPN_INTERFACE.to_owned(),
        ExitId::File(number) => format!("wgx{}", number.get()),
    }
}

/// The routing table of an exit.
pub fn exit_table(id: ExitId) -> u32 {
    match id {
        ExitId::ForestVpn => FORESTVPN_TABLE,
        ExitId::File(number) => number.get().into(),
    }
}

/// The exit of an interface that carries an exit's name, ours by that name.
pub fn exit_of_interface(name: &str) -> Option<ExitId> {
    if name == FORESTVPN_INTERFACE {
        return Some(ExitId::ForestVpn);
    }
    let number = name.strip_prefix("wgx")?.parse().ok()?;
    ExitNumber::new(number).ok().map(ExitId::File)
}

/// The default routes of the main table that name a way out: none of an exit, none that lets
/// nothing out.
fn defaults(facts: &Facts) -> impl Iterator<Item = &RouteFact> {
    facts.routes.iter().filter(|r| {
        r.table == MAIN
            && r.dest.prefix() == 0
            && !matches!(r.device.as_str(), "" | "lo")
            && exit_of_interface(&r.device).is_none()
    })
}

/// The interface of the default route with the lowest metric in the main table.
pub fn uplink(facts: &Facts) -> Option<&str> {
    defaults(facts)
        .min_by_key(|r| (r.dest.addr().is_ipv6(), r.metric))
        .map(|r| r.device.as_str())
}

/// The addresses of `fvpn0`, without the one that every interface makes for itself.
fn forestvpn_addresses(facts: &Facts) -> impl Iterator<Item = IpAddr> + '_ {
    let links = facts.links.iter().filter(|l| l.name == FORESTVPN_INTERFACE);
    let all = links.flat_map(|l| &l.addresses).map(IpNet::addr);
    all.filter(|a| !matches!(a, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80))
}

/// The addresses of `fvpn0` outside the ranges of app devices: the first of each family.
fn exit_addresses(facts: &Facts) -> (Option<IpAddr>, Option<IpAddr>) {
    let apps: Vec<IpNet> = [APPS4, APPS6]
        .iter()
        .filter_map(|r| r.parse().ok())
        .collect();
    let first = |v6: bool| {
        forestvpn_addresses(facts)
            .find(|a| a.is_ipv6() == v6 && !apps.iter().any(|r| r.contains(*a)))
    };
    (first(false), first(true))
}

/// The addresses that this exit has and no card of the server. Masquerade may take any of them.
fn only_its_own(state: &State, facts: &Facts, exit: &Exit) -> Vec<IpAddr> {
    let mut all: Vec<IpAddr> = match exit {
        Exit::File { file, .. } => file.addresses.iter().map(IpNet::addr).collect(),
        Exit::ForestVpn { .. } => forestvpn_addresses(facts).collect(),
    };
    let others = facts.links.iter();
    let others = others.filter(|l| exit_of_interface(&l.name).is_none());
    let servers: Vec<IpAddr> = others.flat_map(|l| &l.addresses).map(IpNet::addr).collect();
    all.retain(|a| (state.server.ipv6 || a.is_ipv4()) && !servers.contains(a));
    all
}

/// One source of traffic behind a network: a device's address or a LAN behind a site.
struct Source<'a> {
    net: &'a str,
    from: IpNet,
    exit: ExitRef,
    /// The resolver of the exit, asked only through that exit.
    asks: Option<Ipv4Addr>,
    /// Where port 53 of the server's tunnel address goes.
    dns: Option<Ipv4Addr>,
}

/// The ranges of the networks, with IPv6 only while it is on.
fn ranges(state: &State, net: &Network) -> Vec<IpNet> {
    let six = net.address6.filter(|_| state.server.ipv6);
    std::iter::once(net.address4).chain(six).collect()
}

/// The resolver of an exit, asked only through that exit. A file that names none gets a public
/// one: the server's own if it is public, never one on the LAN.
pub fn exit_resolver(state: &State, exit: &Exit) -> Ipv4Addr {
    let public = |a: &Ipv4Addr| {
        let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
        !(a.is_private() || a.is_loopback() || a.is_link_local() || shared)
    };
    match exit {
        Exit::ForestVpn { .. } => FORESTVPN_RESOLVER,
        Exit::File { file, .. } => file.dns.unwrap_or(match state.server.dns {
            ServerDns::Address(a) if public(&a) => a,
            _ => Ipv4Addr::new(9, 9, 9, 9),
        }),
    }
}

fn source<'a>(state: &State, net: &'a Network, device: &Device, from: IpNet) -> Source<'a> {
    let asks = match device.exit {
        ExitRef::Via(id) => state
            .exits
            .iter()
            .find(|e| e.id() == id)
            .map(|e| exit_resolver(state, e)),
        ExitRef::Direct => None,
    };
    let server = match state.server.dns {
        ServerDns::Address(a) => Some(a),
        ServerDns::Server => None,
    };
    Source {
        net: net.name.as_str(),
        from,
        exit: device.exit,
        asks,
        dns: match device.dns {
            DeviceDns::Address(a) => Some(a),
            DeviceDns::Server => None,
            DeviceDns::Auto => asks.or(server),
        },
    }
}

/// The devices that may connect, of the networks that run.
fn admitted(state: &State) -> impl Iterator<Item = (&Network, &Device)> {
    state
        .networks
        .iter()
        .filter(|n| !n.stopped)
        .flat_map(|n| n.devices.iter().map(move |d| (n, d)))
        .filter(|(_, d)| matches!(d.admission, Admission::Active(_)))
}

/// Every device that may connect, then the LANs behind sites and the further addresses of
/// adopted devices. A LAN that shares addresses with a network or with an earlier entry is left
/// out, and so kept from the internet: in a set it would open the guard for more than it names.
fn sources(state: &State) -> Vec<Source<'_>> {
    let own: Vec<IpNet> = state
        .networks
        .iter()
        .flat_map(|n| ranges(state, n))
        .collect();
    let mut out: Vec<Source> = Vec::new();
    for (net, device) in admitted(state) {
        for from in addresses(device).filter(|a| state.server.ipv6 || a.addr().is_ipv4()) {
            out.push(source(state, net, device, from));
        }
    }
    for (net, device) in admitted(state) {
        for lan in &device.site_lan {
            let lan = lan.network();
            let single = lan.prefix() == if lan.addr().is_ipv4() { 32 } else { 128 };
            let taken = lan.prefix() == 0
                || (lan.addr().is_ipv6() && !state.server.ipv6)
                || (!single && own.iter().any(|r| r.overlaps(&lan)))
                || out.iter().any(|s| s.from.overlaps(&lan));
            if !taken {
                out.push(source(state, net, device, lan));
            }
        }
    }
    out
}

/// A device's own addresses.
fn addresses(device: &Device) -> impl Iterator<Item = IpNet> {
    let four = device.address4.and_then(|a| IpNet::new(a.into(), 32).ok());
    let six = device.address6.and_then(|a| IpNet::new(a.into(), 128).ok());
    four.into_iter().chain(six)
}

fn family(range: IpNet) -> Family {
    if range.addr().is_ipv4() {
        Family::V4
    } else {
        Family::V6
    }
}

fn rules(state: &State, facts: &Facts, sources: &[Source]) -> Vec<Rule> {
    let rule = |family, pref, table| Rule {
        family,
        pref,
        iif: None,
        oif: None,
        from: None,
        to: None,
        table,
        suppress_prefix: None,
    };
    let exit_of = |s: &Source| match s.exit {
        ExitRef::Via(id) if state.exits.iter().any(|e| e.id() == id) => Some(exit_table(id)),
        _ => None,
    };
    let mut out = Vec::new();
    for s in sources.iter().filter(|s| s.from.addr().is_ipv4()) {
        if let (Some(table), Some(resolver)) = (exit_of(s), s.asks) {
            out.push(Rule {
                iif: Some(s.net.to_owned()),
                from: Some(s.from),
                to: Some(resolver.into()),
                ..rule(Family::V4, 6999, table)
            });
        }
    }
    let families: &[Family] = if state.server.ipv6 {
        &[Family::V4, Family::V6]
    } else {
        &[Family::V4]
    };
    for net in state.networks.iter().filter(|n| !n.stopped) {
        for f in families {
            out.push(Rule {
                iif: Some(net.name.to_string()),
                suppress_prefix: Some(0),
                ..rule(*f, 7000, MAIN)
            });
        }
    }
    for s in sources {
        if let Some(table) = exit_of(s) {
            out.push(Rule {
                iif: Some(s.net.to_owned()),
                from: Some(s.from),
                ..rule(family(s.from), 7001, table)
            });
        }
    }
    // The other lock on what an exit answers: with the table and the device's network both gone, it
    // would take the server's default route. App devices take that one, and with a file that makes
    // no routes the main table may not know the way to a device.
    let apps = state.server.forestvpn_apps;
    let routed = state.networks.iter().all(|n| n.routes);
    let locked = state.exits.iter().map(Exit::id);
    for id in locked.filter(|id| routed && !(apps && *id == ExitId::ForestVpn)) {
        for f in families {
            let iif = Some(exit_interface(id));
            out.push(Rule {
                iif: iif.clone(),
                suppress_prefix: Some(0),
                ..rule(*f, 7000, MAIN)
            });
            out.push(Rule {
                iif,
                ..rule(*f, 7002, 0)
            });
        }
    }
    for exit in &state.exits {
        for f in families {
            out.push(Rule {
                oif: Some(exit_interface(exit.id())),
                ..rule(*f, 7002, exit_table(exit.id()))
            });
        }
        // While our table is gone nothing translates the answers of an exit back, and they come
        // to the server itself. What it says to that must not name the device's peer on the
        // uplink. Of two exits with one address the first gets it.
        for address in only_its_own(state, facts, exit) {
            let full = if address.is_ipv4() { 32 } else { 128 };
            if let Ok(from) = IpNet::new(address, full) {
                out.push(Rule {
                    iif: Some("lo".to_owned()),
                    from: Some(from),
                    ..rule(family(from), 7002, exit_table(exit.id()))
                });
            }
        }
    }
    out
}

/// The ranges behind sites that get a route, each with its network's interface.
fn site_routes<'a>(
    state: &'a State,
    facts: &'a Facts,
) -> impl Iterator<Item = (IpNet, &'a str)> + 'a {
    state
        .networks
        .iter()
        .filter(|n| !n.stopped && n.routes)
        .flat_map(|n| n.devices.iter().map(move |d| (n, d)))
        .filter(|(_, d)| matches!(d.admission, Admission::Active(_)))
        .flat_map(|(n, d)| d.site_lan.iter().map(|l| (l.network(), n.name.as_str())))
        .filter(|(lan, _)| state.server.ipv6 || lan.addr().is_ipv4())
        .filter(|(lan, interface)| route_allowed(*lan, interface, facts))
}

fn routes(state: &State, facts: &Facts) -> Vec<PlanRoute> {
    let mut out = Vec::new();
    let all = |v6| {
        IpNet::new(
            if v6 {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            },
            0,
        )
    };
    let own = exit_addresses(facts);
    for exit in &state.exits {
        let (table, device) = (exit_table(exit.id()), exit_interface(exit.id()));
        for v6 in [false, true] {
            if v6 && !state.server.ipv6 {
                continue;
            }
            let Ok(dest) = all(v6) else { continue };
            // Without an address of this family the exit has no way for it.
            let has = match exit {
                Exit::File { file, .. } => file.addresses.iter().any(|a| a.addr().is_ipv6() == v6),
                Exit::ForestVpn { .. } => !v6 || own.1.is_some(),
            };
            if has {
                // With the apps on, `fvpn0` has two addresses, and ours is the one outside
                // their range.
                let src = (exit.id() == ExitId::ForestVpn && state.server.forestvpn_apps)
                    .then_some(if v6 { own.1 } else { own.0 })
                    .flatten();
                out.push(PlanRoute {
                    table,
                    dest,
                    target: Target::Device(device.clone()),
                    metric: None,
                    src,
                });
            }
            out.push(PlanRoute {
                table,
                dest,
                target: Target::Unreachable,
                metric: Some(LAST),
                src: None,
            });
        }
    }
    out.extend(site_routes(state, facts).map(|(lan, interface)| PlanRoute {
        table: MAIN,
        dest: lan,
        target: Target::Device(interface.to_owned()),
        metric: None,
        src: None,
    }));
    out
}

fn links(state: &State, facts: &Facts) -> Vec<PlanLink> {
    let mut out: Vec<PlanLink> = state
        .networks
        .iter()
        .filter(|n| !n.stopped)
        .map(|net| PlanLink {
            name: net.name.to_string(),
            addresses: ranges(state, net),
            mtu: mtu(net, facts).into(),
            range_route: true,
        })
        .collect();
    for exit in &state.exits {
        if let Exit::File { file, .. } = exit {
            out.push(PlanLink {
                name: exit_interface(exit.id()),
                addresses: file
                    .addresses
                    .iter()
                    .filter(|a| state.server.ipv6 || a.addr().is_ipv4())
                    .copied()
                    .collect(),
                mtu: file.mtu.unwrap_or(1420).into(),
                range_route: false,
            });
        }
    }
    out
}

/// In the order in which they are written: `accept_ra` before IPv6 forwarding.
fn sysctls(state: &State, facts: &Facts) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    if state.networks.is_empty() && !state.server.forestvpn_apps {
        return out;
    }
    let ours = |name: &str| {
        state.networks.iter().any(|n| n.name.as_str() == name) || exit_of_interface(name).is_some()
    };
    let mut set = |name: String, value: &str| out.push((name, value.to_owned()));
    if !facts.openwrt {
        if state.server.ipv6 {
            // A server that lives from router advertisements would lose its own IPv6.
            for (name, value) in &facts.sysctls {
                let interface = name
                    .strip_prefix("net/ipv6/conf/")
                    .and_then(|n| n.strip_suffix("/accept_ra"));
                if value == "1" && interface.is_some_and(|i| i != "all" && !ours(i)) {
                    set(name.clone(), "2");
                }
            }
        }
        set("net/ipv4/ip_forward".to_owned(), "1");
        if state.server.ipv6 {
            set("net/ipv6/conf/all/forwarding".to_owned(), "1");
        }
    }
    for exit in &state.exits {
        let interface = exit_interface(exit.id());
        set(format!("net/ipv4/conf/{interface}/rp_filter"), "2");
    }
    out
}

/// Whether IPv6 is on in fact: the setting says so and this kernel has it.
pub fn ipv6_on(server: &Server, facts: &Facts) -> bool {
    server.ipv6 && !facts.no_ipv6
}

/// The state as this kernel can have it: one without IPv6 takes nothing of it. The server's
/// setting stays as it is.
pub fn possible<'a>(state: &'a State, facts: &Facts) -> Cow<'a, State> {
    let mut state = Cow::Borrowed(state);
    if state.server.ipv6 && !ipv6_on(&state.server, facts) {
        state.to_mut().server.ipv6 = false;
    }
    state
}

/// Everything the kernel and its neighbours should have.
pub fn plan(state: &State, facts: &Facts) -> NetPlan {
    let state = &*possible(state, facts);
    let sources = sources(state);
    NetPlan {
        links: links(state, facts),
        rules: rules(state, facts, &sources),
        routes: routes(state, facts),
        nft: nft::text(state, facts, &sources),
        sysctls: sysctls(state, facts),
        neighbours: neighbours(state, facts),
    }
}

#[cfg(test)]
mod tests;

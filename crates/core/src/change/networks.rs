//! The changes of networks.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{etag, refuse, refuse_with, trimmed, Tagged};
use crate::code::Code;
use crate::model::{
    Device, EngineKind, Etag, IfName, Network, NetworkEdit, NewNetwork, Refusal, StartedBy, State,
};
use crate::tunnel::{IpNet, SecretKey};
use crate::wire::Ctx;

type Done = Result<(), Refusal>;

/// The first port a new network is given.
const PORT: u16 = 51820;
/// Ranges that others use by default, which a new network keeps away from.
const COMMON: [(u8, u8); 8] = [
    (0, 0),
    (0, 1),
    (1, 1),
    (6, 0),
    (7, 0),
    (8, 0),
    (10, 0),
    (66, 66),
];

pub(super) fn network<'a>(state: &'a mut State, name: &IfName) -> Result<&'a mut Network, Refusal> {
    let found = state.networks.iter_mut().find(|n| &n.name == name);
    found.ok_or(refuse(Code::NotFound, "network"))
}

/// Networks stand in the order of their files; a router's in the order of its sections.
pub(super) fn insert_network(state: &mut State, net: Network, ctx: &Ctx) {
    let at = state.networks.iter().position(|n| n.name > net.name);
    match at.filter(|_| !ctx.facts.openwrt) {
        Some(at) => state.networks.insert(at, net),
        None => state.networks.push(net),
    }
}

fn engine_there(engine: EngineKind, ctx: &Ctx) -> Done {
    if engine != EngineKind::Fvpnq {
        return Ok(());
    }
    if ctx.host.exits_and_engines_off {
        return Err(Code::TurnedOffByHost.into());
    }
    if !ctx.forestvpn.engine {
        return Err(refuse(Code::EngineMissing, "engine"));
    }
    Ok(())
}

fn port_free(state: &State, port: u16, but: Option<&IfName>) -> Done {
    if port == 0 {
        return Err(refuse(Code::PortInvalid, "port"));
    }
    let mut others = state.networks.iter().filter(|n| Some(&n.name) != but);
    if others.any(|n| n.port == port) {
        return Err(refuse_with(
            Code::PortTaken,
            "port",
            "port",
            port.to_string(),
        ));
    }
    Ok(())
}

fn mtu_valid(mtu: Option<u16>) -> Done {
    if mtu.is_some_and(|m| !(1280..=1500).contains(&m)) {
        return Err(refuse(Code::BadRequest, "mtu"));
    }
    Ok(())
}

/// A single address among a device's ranges, while it has none of its own: its address,
/// written where the network's range did not hold it.
fn outside(device: &Device, range: &IpNet) -> bool {
    device.address4.is_none() && range.addr().is_ipv4() && range.prefix() == 32
}

/// Whether a range is free for the network `name`: no other network, no site and nothing
/// else on the machine has a part of it.
fn range_free(state: &State, range: IpNet, name: &IfName, ctx: &Ctx) -> Done {
    let networks = state.networks.iter().filter(|n| &n.name != name);
    // Its own devices' addresses are not in the way of a network's own range.
    let sites = state.networks.iter().flat_map(|n| {
        n.devices.iter().flat_map(move |d| {
            let lans = d.site_lan.iter().copied();
            lans.filter(move |lan| &n.name != name || !outside(d, lan))
        })
    });
    let ours = networks.map(|n| n.address4).chain(sites);
    let links = ctx.facts.links.iter().filter(|l| l.name != name.as_str());
    let routes = ctx
        .facts
        .routes
        .iter()
        .filter(|r| r.dest.prefix() != 0 && r.protocol != 119 && r.device != name.as_str());
    let mut taken = ours
        .chain(links.flat_map(|l| l.addresses.iter().copied()))
        .chain(routes.map(|r| r.dest));
    if taken.any(|t| t.overlaps(&range)) {
        return Err(refuse_with(
            Code::RangeClash,
            "range",
            "range",
            range.to_string(),
        ));
    }
    Ok(())
}

/// The range of a network that was asked for, as its first address and the server's.
fn usable(range: IpNet) -> Result<(u32, u32), Refusal> {
    let bad = refuse(Code::RangeInvalid, "range");
    let IpAddr::V4(start) = range.network().addr() else {
        return Err(bad);
    };
    // Loopback, link-local, multicast and what has no use yet.
    let first = start.octets()[0];
    let special = first == 0 || first >= 224 || start.is_loopback() || start.is_link_local();
    if special || !(8..=30).contains(&range.prefix()) {
        return Err(bad);
    }
    let start = u32::from(start);
    Ok((start, start.saturating_add(1)))
}

fn v4(address: u32, prefix: u8) -> Result<IpNet, Refusal> {
    Ok(IpNet::new(Ipv4Addr::from(address).into(), prefix)?)
}

fn random_range(state: &State, name: &IfName, ctx: &Ctx) -> Result<IpNet, Refusal> {
    let [a, b] = [ctx.random.get(32), ctx.random.get(33)].map(|r| r.copied().unwrap_or(0));
    let first = u16::from_be_bytes([a, b]);
    (0..=u16::MAX)
        .map(|i| first.wrapping_add(i).to_be_bytes())
        .filter(|[x, y]| !COMMON.contains(&(*x, *y)))
        .filter_map(|[x, y]| IpNet::new(Ipv4Addr::new(10, x, y, 0).into(), 24).ok())
        .find(|range| range_free(state, *range, name, ctx).is_ok())
        .ok_or(refuse(Code::RangeFull, "range"))
}

pub(super) fn add_network(state: &mut State, new: &NewNetwork, ctx: &Ctx) -> Done {
    // On a router the section's name is the interface's, and ours start with `wgrest_`.
    let prefix = if ctx.facts.openwrt { "wgrest_wg" } else { "wg" };
    let taken = |name: &IfName| {
        state.networks.iter().any(|n| &n.name == name)
            || ctx.files.contains(name)
            || ctx.facts.links.iter().any(|l| l.name == name.as_str())
    };
    let name = (0..1000)
        .filter_map(|i| format!("{prefix}{i}").parse::<IfName>().ok())
        .find(|name| !taken(name))
        .ok_or(refuse(Code::NameInUse, "network"))?;
    engine_there(new.engine, ctx)?;
    let port = match new.port {
        Some(port) => port,
        None => (PORT..u16::MAX)
            .find(|&p| !ctx.ports.contains(&p) && port_free(state, p, None).is_ok())
            .ok_or(refuse(Code::PortTaken, "port"))?,
    };
    port_free(state, port, None)?;
    mtu_valid(new.mtu)?;
    let range = match new.range {
        Some(range) => {
            usable(range)?;
            range_free(state, range.network(), &name, ctx)?;
            range
        }
        None => random_range(state, &name, ctx)?,
    };
    let (_, server) = usable(range)?;
    let mut key = [0u8; 32];
    for (slot, byte) in key.iter_mut().zip(ctx.random) {
        *slot = byte;
    }
    // As `wg genkey` clamps it.
    let [first, .., last] = &mut key;
    *first &= 248;
    *last = (*last & 127) | 64;
    let address6 = if state.server.ipv6 {
        let mut six = [0u8; 16];
        for (slot, byte) in six.iter_mut().zip(ctx.random.iter().skip(40)).take(8) {
            *slot = *byte;
        }
        let [prefix, .., one] = &mut six;
        (*prefix, *one) = (0xfd, 1);
        Some(IpNet::new(Ipv6Addr::from(six).into(), 64)?)
    } else {
        None
    };
    let net = Network {
        name,
        title: new.title.as_ref().map(trimmed),
        key: SecretKey::new(key),
        port,
        address4: v4(server, range.prefix())?,
        address6,
        mtu: new.mtu,
        engine: new.engine,
        lan: new.lan,
        stopped: false,
        adopted: StartedBy::Nothing,
        routes: true,
        devices: Vec::new(),
    };
    insert_network(state, net, ctx);
    Ok(())
}

/// Moves the server and every device to the same number in another range.
fn renumber(net: &mut Network, range: IpNet) -> Done {
    let (start, first) = usable(range)?;
    let IpAddr::V4(old) = net.address4.network().addr() else {
        return Err(refuse(Code::RangeInvalid, "range"));
    };
    let old = u32::from(old);
    let last = (1u64 << (32 - u32::from(range.prefix()))) - 1;
    let moved = |a: u32| {
        a.checked_sub(old)
            .filter(|&host| host > 0 && u64::from(host) < last)
            .and_then(|host| start.checked_add(host))
    };
    let host = |a: u32| a > start && u64::from(a - start) < last;
    let server = match net.address4.addr() {
        // A single address has no number in its range to take along: it stays where it can.
        IpAddr::V4(a) if net.address4.prefix() == 32 && host(a.into()) => a.into(),
        IpAddr::V4(a) => moved(u32::from(a)).unwrap_or(first),
        IpAddr::V6(_) => first,
    };
    let full = || refuse_with(Code::RangeFull, "range", "range", range.to_string());
    let clash = || refuse_with(Code::RangeClash, "range", "range", range.to_string());
    let takes_in =
        |d: &Device, lan: &IpNet| outside(d, lan) && range.network().contains(lan.addr());
    // Too small: not a number for the server and one for every device.
    let devices = net.devices.iter();
    let wanted = devices
        .filter(|d| d.address4.is_some() || d.site_lan.iter().any(|lan| takes_in(d, lan)))
        .count();
    if wanted as u64 >= last - 1 {
        return Err(full());
    }
    let mut taken = BTreeSet::from([server]);
    for device in &mut net.devices {
        let Some(a) = device.address4 else { continue };
        let a = u32::from(a);
        // A number past the end does not fit; the first, the last or a taken one collides.
        if u64::from(a.saturating_sub(old)) > last {
            return Err(full());
        }
        let new = moved(a)
            .filter(|&new| taken.insert(new))
            .ok_or_else(clash)?;
        device.address4 = Some(Ipv4Addr::from(new));
    }
    // What the new range holds is an address of it, as the file will read from now on.
    for device in &mut net.devices {
        let found = device.site_lan.iter().position(|lan| takes_in(device, lan));
        let Some(at) = found else { continue };
        let IpAddr::V4(a) = device.site_lan.remove(at).addr() else {
            continue;
        };
        if !host(a.into()) || !taken.insert(a.into()) {
            return Err(clash());
        }
        device.address4 = Some(a);
    }
    // Only one address of a device was taken in: nothing else behind one may lie in the range.
    let mut lans = net.devices.iter().flat_map(|d| &d.site_lan);
    if lans.any(|lan| lan.overlaps(&range.network())) {
        return Err(clash());
    }
    net.address4 = v4(server, range.prefix())?;
    Ok(())
}

pub(super) fn edit_network(
    state: &mut State,
    name: &IfName,
    tag: Etag,
    edit: &NetworkEdit,
    ctx: &Ctx,
) -> Done {
    let net = network(state, name)?;
    if matches!(tag, Etag::Is(seen) if seen != etag(Tagged::Network(net))) {
        return Err(Code::ChangedMeanwhile.into());
    }
    if let Some(port) = edit.port {
        port_free(state, port, Some(name))?;
    }
    if let Some(range) = edit.range {
        usable(range)?;
        range_free(state, range.network(), name, ctx)?;
    }
    if let Some(engine) = edit.engine {
        engine_there(engine, ctx)?;
    }
    if let Some(mtu) = edit.mtu {
        mtu_valid(mtu)?;
    }
    let net = network(state, name)?;
    if let Some(range) = edit.range {
        renumber(net, range)?;
    }
    if let Some(title) = &edit.title {
        net.title = title.as_ref().map(trimmed);
    }
    net.port = edit.port.unwrap_or(net.port);
    net.mtu = edit.mtu.unwrap_or(net.mtu);
    net.lan = edit.lan.unwrap_or(net.lan);
    net.engine = edit.engine.unwrap_or(net.engine);
    Ok(())
}

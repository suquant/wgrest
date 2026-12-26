//! Addresses, routes and rules. Ours carry protocol 119, so that cleaning up needs no record.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wgrest_core::model::IfName;
use wgrest_core::tunnel::{Family, IpNet, PlanRoute, Rule, Target};
use wgrest_core::wire::{Fault, RouteFact, Step};

use super::{
    array, attrs, fault, link_index, refusal, talk, Msg, ACK, CREATE_EXCL, DUMP, INET, INET6, ROUTE,
};

const PROTOCOL: u8 = 119;

const NEWADDR: u16 = 20;
const DELADDR: u16 = 21;
const GETADDR: u16 = 22;
const NEWROUTE: u16 = 24;
const DELROUTE: u16 = 25;
const GETROUTE: u16 = 26;
const NEWRULE: u16 = 32;
const DELRULE: u16 = 33;
const GETRULE: u16 = 34;
/// Create it, or put it in place of the one there is.
const CREATE_REPLACE: u16 = 0x500;

// RTA_*, and the same numbers as FRA_* for a rule's addresses.
const DST: u16 = 1;
const SRC: u16 = 2;
const IIF: u16 = 3;
const OIF: u16 = 4;
const GATEWAY: u16 = 5;
const PRIORITY: u16 = 6;
const PREFSRC: u16 = 7;
const MULTIPATH: u16 = 9;
const TABLE: u16 = 15;
// FRA_*
const IIFNAME: u16 = 3;
const RULE_PRIORITY: u16 = 6;
const SUPPRESS_PREFIXLEN: u16 = 14;
const OIFNAME: u16 = 17;
const RULE_PROTOCOL: u16 = 21;

const UNICAST: u8 = 1;
const UNREACHABLE: u8 = 7;
const PROHIBIT: u8 = 8;

fn bytes(address: IpAddr) -> (u8, Vec<u8>) {
    match address {
        IpAddr::V4(a) => (INET, a.octets().to_vec()),
        IpAddr::V6(a) => (INET6, a.octets().to_vec()),
    }
}

fn address(data: &[u8]) -> Option<IpAddr> {
    match data.len() {
        4 => array::<4>(data, 0).map(IpAddr::from),
        16 => array::<16>(data, 0).map(IpAddr::from),
        _ => None,
    }
}

fn number(data: &[u8]) -> u32 {
    array(data, 0).map_or(0, u32::from_ne_bytes)
}

/// A range from what a message says; without an address it is all of the family.
fn range(family: u8, data: Option<IpAddr>, length: u8) -> Option<IpNet> {
    let none = match family {
        INET => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        INET6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => return None,
    };
    IpNet::new(data.unwrap_or(none), length).ok()
}

/// `struct rtmsg` and `struct fib_rule_hdr`, which have the same size. The table stands in an
/// attribute, which holds any number.
fn header(family: u8, dst: u8, src: u8, protocol: u8, scope: u8, kind: u8, flags: u32) -> [u8; 12] {
    let [a, b, c, d] = flags.to_ne_bytes();
    [family, dst, src, 0, 0, protocol, scope, kind, a, b, c, d]
}

fn address_msg(kind: u16, flags: u16, index: u32, net: IpNet) -> Msg {
    let (family, ip) = bytes(net.addr());
    let [a, b, c, d] = index.to_ne_bytes();
    let mut msg = Msg::new(kind, flags, &[family, net.prefix(), 0, 0, a, b, c, d]);
    // IFA_LOCAL and IFA_ADDRESS.
    msg.attr(2, &ip);
    msg.attr(1, &ip);
    msg
}

/// Adds an address without a route for its range if `route` is false.
pub fn addr_add(net: &IfName, address: IpNet, route: bool) -> Result<(), Fault> {
    let add = || {
        let index = link_index(net.as_str())?;
        let mut msg = address_msg(NEWADDR, ACK | CREATE_EXCL, index, address);
        if !route {
            // IFA_F_NOPREFIXROUTE.
            msg.attr(8, &0x200u32.to_ne_bytes());
        }
        talk(ROUTE, msg)
    };
    unless(add(), libc::EEXIST).map_err(|e| fault(Step::Address, net, &e))
}

/// Removes an address; one that is not there is fine.
pub fn addr_del(net: &IfName, address: IpNet) -> Result<(), Fault> {
    let del = || {
        let index = link_index(net.as_str())?;
        talk(ROUTE, address_msg(DELADDR, ACK, index, address))
    };
    unless(del(), libc::EADDRNOTAVAIL).map_err(|e| fault(Step::Address, net, &e))
}

/// The interface and address a message is about; none for one that only holds on its link.
fn address_of(body: &[u8]) -> Option<(u32, IpNet)> {
    let [_, length, _, scope] = array(body, 0)?;
    let index = u32::from_ne_bytes(array(body, 4)?);
    let (mut local, mut other) = (None, None);
    for (kind, data) in attrs(body.get(8..)?) {
        match kind {
            1 => other = address(data),
            // Of a point-to-point link this is ours and the other is the far end.
            2 => local = address(data),
            _ => {}
        }
    }
    let net = IpNet::new(local.or(other)?, length).ok()?;
    // RT_SCOPE_LINK.
    (scope != 253).then_some((index, net))
}

/// The addresses of an interface, without those of its link.
pub fn addr_list(net: &IfName) -> Result<Vec<IpNet>, Fault> {
    let list = || {
        let index = link_index(net.as_str())?;
        let replies = talk(ROUTE, Msg::new(GETADDR, ACK | DUMP, &[0; 8]))?;
        Ok(replies
            .iter()
            .filter_map(|r| address_of(r))
            .filter(|(of, _)| *of == index)
            .map(|(_, address)| address)
            .collect())
    };
    list().map_err(|e: io::Error| fault(Step::Address, net, &e))
}

/// Success, or the one error that says it is so already.
fn unless(result: io::Result<Vec<Vec<u8>>>, fine: i32) -> io::Result<()> {
    match result {
        Err(e) if e.raw_os_error() != Some(fine) => Err(e),
        _ => Ok(()),
    }
}

/// The message about a route; `oif` is the number of its interface.
pub(super) fn route_msg(kind: u16, flags: u16, route: &PlanRoute, oif: Option<u32>) -> Msg {
    let (family, dest) = bytes(route.dest.network().addr());
    let (mut scope, what) = match route.target {
        // A route of IPv4 without a gateway holds on the link.
        Target::Device(_) if family == INET => (253, UNICAST),
        Target::Device(_) => (0, UNICAST),
        Target::Unreachable => (0, UNREACHABLE),
    };
    // RT_SCOPE_NOWHERE deletes whatever the scope is.
    if kind == DELROUTE {
        scope = 255;
    }
    let fixed = header(family, route.dest.prefix(), 0, PROTOCOL, scope, what, 0);
    let mut msg = Msg::new(kind, flags, &fixed);
    msg.attr(TABLE, &route.table.to_ne_bytes());
    if route.dest.prefix() > 0 {
        msg.attr(DST, &dest);
    }
    if let Some(index) = oif {
        msg.attr(OIF, &index.to_ne_bytes());
    }
    if let Some(metric) = route.metric {
        msg.attr(PRIORITY, &metric.to_ne_bytes());
    }
    if let Some(source) = route.src {
        msg.attr(PREFSRC, &bytes(source).1);
    }
    msg
}

fn change_route(kind: u16, flags: u16, route: &PlanRoute) -> io::Result<Vec<Vec<u8>>> {
    let oif = match &route.target {
        Target::Device(name) => Some(link_index(name)?),
        Target::Unreachable => None,
    };
    talk(ROUTE, route_msg(kind, flags, route, oif))
}

fn route_network(route: &PlanRoute) -> Option<IfName> {
    match &route.target {
        Target::Device(name) => name.parse().ok(),
        Target::Unreachable => None,
    }
}

/// Adds or replaces a route of ours.
/// An interface that is not up yet takes no route: `fv` makes `fvpn0` first and brings it up
/// when it is connected. Until the kernel tells of that, the table's `unreachable` holds.
pub fn route_add(route: &PlanRoute) -> Result<(), Fault> {
    match change_route(NEWROUTE, ACK | CREATE_REPLACE, route) {
        Err(e) if e.raw_os_error() != Some(libc::ENETDOWN) => {
            Err(refusal(Step::Routes, route_network(route), &e))
        }
        _ => Ok(()),
    }
}

/// Removes a route of ours; one that is not there, or whose interface is not, is fine.
pub fn route_del(route: &PlanRoute) -> Result<(), Fault> {
    match change_route(DELROUTE, ACK, route) {
        Err(e) if !matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENODEV)) => {
            Err(refusal(Step::Routes, route_network(route), &e))
        }
        _ => Ok(()),
    }
}

/// Whether a route of a dump is one: not the kernel's own bookkeeping, nor an entry of its cache.
fn listed(body: &[u8]) -> bool {
    let kind = array::<1>(body, 7).map_or(0, |k| k[0]);
    // RTM_F_CLONED
    let cached = array(body, 8).map_or(0, u32::from_ne_bytes) & 0x200 != 0;
    matches!(kind, UNICAST | 6..=PROHIBIT) && !cached
}

/// A route from a message.
pub(super) fn route_of(body: &[u8], name: &dyn Fn(u32) -> String) -> Option<RouteFact> {
    let [family, length, _, _, table, protocol] = array(body, 0)?;
    let mut route = RouteFact {
        dest: range(family, None, 0)?,
        device: String::new(),
        gateway: None,
        table: table.into(),
        protocol,
        metric: 0,
    };
    let mut dest = None;
    for (kind, data) in attrs(body.get(12..)?) {
        match kind {
            DST => dest = address(data),
            OIF => route.device = name(number(data)),
            GATEWAY => route.gateway = address(data),
            PRIORITY => route.metric = number(data),
            TABLE => route.table = number(data),
            _ => {}
        }
    }
    route.dest = range(family, dest, length)?;
    Some(route)
}

/// A route by its hops: one over two lines is a route for each of them.
fn routes_of(body: &[u8], name: &dyn Fn(u32) -> String) -> Vec<RouteFact> {
    let Some(route) = route_of(body, name) else {
        return Vec::new();
    };
    let hops = attrs(body.get(12..).unwrap_or_default()).find(|a| a.0 == MULTIPATH);
    let Some((_, mut hops)) = hops else {
        return vec![route];
    };
    // Each is its length, two bytes, the interface, then its own attributes.
    std::iter::from_fn(|| {
        let length = usize::from(u16::from_ne_bytes(array(hops, 0)?));
        let device = name(u32::from_ne_bytes(array(hops, 4)?));
        let gateway = attrs(hops.get(8..length)?).find(|a| a.0 == GATEWAY);
        hops = hops.get(length.next_multiple_of(4)..).unwrap_or_default();
        Some(RouteFact {
            device,
            gateway: gateway.and_then(|g| address(g.1)),
            ..route.clone()
        })
    })
    .collect()
}

/// The name of each interface by its number.
fn names() -> io::Result<BTreeMap<u32, String>> {
    let replies = talk(ROUTE, Msg::new(super::GETLINK, ACK | DUMP, &[0; 16]))?;
    Ok(replies.iter().filter_map(|r| link_of(r)).collect())
}

fn link_of(body: &[u8]) -> Option<(u32, String)> {
    let index = u32::from_ne_bytes(array(body, 4)?);
    let name = attrs(body.get(16..)?).find(|a| a.0 == 3)?.1;
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    Some((index, String::from_utf8_lossy(name).into_owned()))
}

fn facts<'a>(replies: impl Iterator<Item = &'a Vec<u8>>) -> io::Result<Vec<RouteFact>> {
    let names = names()?;
    let name = |index| names.get(&index).cloned().unwrap_or_default();
    Ok(replies.flat_map(|r| routes_of(r, &name)).collect())
}

/// The routes of all tables.
pub fn route_list() -> Result<Vec<RouteFact>, Fault> {
    talk(ROUTE, Msg::new(GETROUTE, ACK | DUMP, &[0; 12]))
        .and_then(|replies| facts(replies.iter().filter(|r| listed(r))))
        .map_err(|e| refusal(Step::Routes, None, &e))
}

/// The route of a packet from `from` to `to` that comes in on `iif`. A fault where there is
/// none, or it is unreachable.
pub fn route_get(to: IpAddr, from: IpAddr, iif: &IfName) -> Result<RouteFact, Fault> {
    let get = || {
        let (family, to) = bytes(to);
        let (other, from) = bytes(from);
        if family != other {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let length = if family == INET { 32 } else { 128 };
        // RTM_F_LOOKUP_TABLE: say which table it was.
        let mut msg = Msg::new(
            GETROUTE,
            ACK,
            &header(family, length, length, 0, 0, 0, 0x1000),
        );
        msg.attr(DST, &to);
        msg.attr(SRC, &from);
        msg.attr(IIF, &link_index(iif.as_str())?.to_ne_bytes());
        let replies = talk(ROUTE, msg)?;
        facts(replies.iter())?
            .pop()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENETUNREACH))
    };
    get().map_err(|e| fault(Step::Routes, iif, &e))
}

/// The message about a rule.
pub(super) fn rule_msg(kind: u16, flags: u16, rule: &Rule) -> Msg {
    let family = match rule.family {
        Family::V4 => INET,
        Family::V6 => INET6,
    };
    let to = rule.to.map(bytes);
    let from = rule.from.map(|r| (r.prefix(), bytes(r.network().addr()).1));
    let to_length = to
        .as_ref()
        .map_or(0, |t| if t.0 == INET { 32 } else { 128 });
    let from_length = from.as_ref().map_or(0, |f| f.0);
    // The place of the type holds the action here: look up a table, or a black hole.
    let action = if rule.table == 0 { 6 } else { 1 };
    let fixed = header(family, to_length, from_length, 0, 0, action, 0);
    let mut msg = Msg::new(kind, flags, &fixed);
    msg.attr(RULE_PRIORITY, &rule.pref.to_ne_bytes());
    msg.attr(TABLE, &rule.table.to_ne_bytes());
    msg.attr(RULE_PROTOCOL, &[PROTOCOL]);
    for (kind, name) in [(IIFNAME, &rule.iif), (OIFNAME, &rule.oif)] {
        if let Some(name) = name {
            msg.attr(kind, &[name.as_bytes(), &[0]].concat());
        }
    }
    if let Some((_, from)) = from {
        msg.attr(SRC, &from);
    }
    if let Some((_, to)) = to {
        msg.attr(DST, &to);
    }
    if let Some(length) = rule.suppress_prefix {
        msg.attr(SUPPRESS_PREFIXLEN, &u32::from(length).to_ne_bytes());
    }
    msg
}

/// A rule of ours from a message; none for any other.
pub(super) fn rule_of(body: &[u8]) -> Option<Rule> {
    let [family, _, from_length, _, table] = array(body, 0)?;
    let mut rule = Rule {
        family: match family {
            INET => Family::V4,
            INET6 => Family::V6,
            _ => return None,
        },
        pref: 0,
        iif: None,
        oif: None,
        from: None,
        to: None,
        table: table.into(),
        suppress_prefix: None,
    };
    let mut ours = false;
    let text = |data: &[u8]| {
        let name = data.strip_suffix(&[0]).unwrap_or(data);
        Some(String::from_utf8_lossy(name).into_owned())
    };
    for (kind, data) in attrs(body.get(12..)?) {
        match kind {
            DST => rule.to = address(data),
            SRC => rule.from = address(data).and_then(|a| IpNet::new(a, from_length).ok()),
            IIFNAME => rule.iif = text(data),
            OIFNAME => rule.oif = text(data),
            RULE_PRIORITY => rule.pref = number(data),
            TABLE => rule.table = number(data),
            // All ones says that nothing is suppressed.
            SUPPRESS_PREFIXLEN => rule.suppress_prefix = u8::try_from(number(data)).ok(),
            RULE_PROTOCOL => ours = data.first() == Some(&PROTOCOL),
            _ => {}
        }
    }
    ours.then_some(rule)
}

/// Adds a rule of ours; one that is there already is fine.
pub fn rule_add(rule: &Rule) -> Result<(), Fault> {
    let msg = rule_msg(NEWRULE, ACK | CREATE_EXCL, rule);
    unless(talk(ROUTE, msg), libc::EEXIST).map_err(|e| refusal(Step::Policy, None, &e))
}

/// Removes a rule of ours; one that is not there is fine.
pub fn rule_del(rule: &Rule) -> Result<(), Fault> {
    let msg = rule_msg(DELRULE, ACK, rule);
    unless(talk(ROUTE, msg), libc::ENOENT).map_err(|e| refusal(Step::Policy, None, &e))
}

/// The rules that carry our protocol number.
pub fn rule_list() -> Result<Vec<Rule>, Fault> {
    let replies = talk(ROUTE, Msg::new(GETRULE, ACK | DUMP, &[0; 12]))
        .map_err(|e| refusal(Step::Policy, None, &e))?;
    Ok(replies.iter().filter_map(|r| rule_of(r)).collect())
}

/// For the fuzzer: the readers of one message.
pub(super) fn fuzz(body: &[u8]) {
    let _ = address_of(body);
    let _ = link_of(body);
    let _ = rule_of(body);
    let _ = routes_of(body, &|index| index.to_string());
}

#[cfg(test)]
mod tests;

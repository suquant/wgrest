//! The changes that are about devices.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{etag, refuse, refuse_with, route_allowed, trimmed, Tagged};
use crate::code::Code;
use crate::conf::read::{addresses, id_of};
use crate::conf::{derived_id, render::device_key};
use crate::model::{
    Access, Admission, Device, DeviceDns, DeviceEdit, DeviceId, DeviceKey, Etag, ExitRef, Hash,
    KeyOrLink, Name, Network, NewDevice, Refusal, Setup, State, Who,
};
use crate::tunnel::{IpNet, PublicKey};
use crate::wire::Ctx;

/// How long a setup link lasts.
pub(super) const LINK_SECONDS: u64 = 86_400;

type Done = Result<(), Refusal>;

/// Two names are one, without regard to case and to spaces around them.
pub(super) fn same(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

fn devices(state: &State) -> impl Iterator<Item = &Device> {
    state.networks.iter().flat_map(|n| &n.devices)
}

fn at(state: &State, id: &DeviceId) -> Result<(usize, usize), Refusal> {
    state
        .networks
        .iter()
        .enumerate()
        .find_map(|(n, net)| Some((n, net.devices.iter().position(|d| &d.id == id)?)))
        .ok_or(refuse(Code::NotFound, "id"))
}

fn device<'a>(state: &'a mut State, id: &DeviceId) -> Result<&'a mut Device, Refusal> {
    let (n, d) = at(state, id)?;
    let net = state.networks.get_mut(n).ok_or(Code::NotFound)?;
    Ok(net.devices.get_mut(d).ok_or(Code::NotFound)?)
}

/// One person, one device of a name.
fn name_free(state: &State, name: &Name, person: Option<&Name>, but: Option<&DeviceId>) -> Done {
    let taken = devices(state).any(|d| {
        Some(&d.id) != but
            && same(d.name.as_str(), name.as_str())
            && same(
                d.person.as_ref().map_or("", Name::as_str),
                person.map_or("", Name::as_str),
            )
    });
    if !taken {
        return Ok(());
    }
    Err(match person {
        Some(person) => refuse_with(Code::NameTaken, "name", "person", person.to_string()),
        None => refuse(Code::NameTaken, "name"),
    })
}

/// A key belongs to one device or one server, paused and ended ones included: otherwise a
/// setup link could take over another device's address.
fn key_free(state: &State, key: PublicKey) -> Done {
    let taken = devices(state).any(|d| device_key(d).is_some_and(|k| k.public == key))
        || state.networks.iter().any(|n| n.key.public() == Ok(key));
    if taken {
        return Err(refuse(Code::KeyInvalid, "public_key"));
    }
    Ok(())
}

/// A date can only be judged by a clock that can be trusted.
fn date_ahead(ends: Option<u64>, ctx: &Ctx) -> Done {
    if ends.is_some_and(|at| ctx.clock_ok && at <= ctx.now.wall) {
        return Err(refuse(Code::DatePast, "ends"));
    }
    Ok(())
}

pub(super) fn dns_valid(a: Ipv4Addr) -> Done {
    if a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_loopback() {
        return Err(refuse(Code::DnsInvalid, "dns"));
    }
    Ok(())
}

pub(super) fn exit_there(state: &State, exit: ExitRef, field: &'static str) -> Done {
    match exit {
        ExitRef::Via(id) if !state.exits.iter().any(|e| e.id() == id) => {
            Err(refuse(Code::NotFound, field))
        }
        _ => Ok(()),
    }
}

fn settings_valid(state: &State, access: &Access, dns: DeviceDns, exit: ExitRef) -> Done {
    if matches!(access, Access::Custom(ranges) if ranges.is_empty()) {
        return Err(refuse(Code::RangeInvalid, "access"));
    }
    if let DeviceDns::Address(a) = dns {
        dns_valid(a)?;
    }
    exit_there(state, exit, "exit")
}

/// The LANs behind a site, as they are stored. None may take the way of another network,
/// another site or the server itself.
fn site_lan(
    state: &State,
    ranges: &[IpNet],
    but: Option<&DeviceId>,
    ctx: &Ctx,
) -> Result<Vec<IpNet>, Refusal> {
    let mut all = Vec::new();
    for range in ranges {
        let range = range.network();
        let too_wide = if range.addr().is_ipv4() { 8 } else { 16 };
        if range.prefix() < too_wide {
            return Err(refuse(Code::RangeInvalid, "site_lan"));
        }
        let networks = state
            .networks
            .iter()
            .flat_map(|n| [Some(n.address4), n.address6])
            .flatten();
        let sites = devices(state)
            .filter(|d| Some(&d.id) != but)
            .flat_map(|d| d.site_lan.iter().copied());
        let mut others = networks.chain(sites).chain(all.iter().copied());
        if others.any(|o| o.overlaps(&range)) || !route_allowed(range, "", &ctx.facts) {
            let mut refusal = refuse_with(Code::RangeClash, "site_lan", "range", range.to_string());
            let holder = devices(state).find(|d| d.site_lan.iter().any(|s| s.overlaps(&range)));
            if let Some(holder) = holder {
                let value = crate::code::Value::Text(holder.name.to_string());
                refusal.values.insert("name".to_owned(), value);
            }
            return Err(refusal);
        }
        all.push(range);
    }
    Ok(all)
}

/// The IPv6 address that goes with a number of the range: none where the network has no IPv6 range
/// with room for it.
fn six(net: &Network, host: u32) -> Option<Ipv6Addr> {
    let range = net.address6?.network();
    let IpAddr::V6(base) = range.addr() else {
        return None;
    };
    let six = Ipv6Addr::from(u128::from(base) | u128::from(host));
    // A /128 is the server's own address and has room for no other.
    (range.prefix() < 128 && range.contains(six.into())).then_some(six)
}

/// The addresses that the server and the devices of a network hold.
fn used(net: &Network, but: Option<&DeviceId>) -> BTreeSet<IpAddr> {
    net.devices
        .iter()
        .filter(|d| Some(&d.id) != but)
        .flat_map(addresses)
        .chain([net.address4.addr()])
        .chain(net.address6.map(|a| a.addr()))
        .collect()
}

/// The first host of the range that nobody has, with the IPv6 address of the same number.
fn free_address(net: &Network) -> Option<(Ipv4Addr, Option<Ipv6Addr>)> {
    let IpAddr::V4(start) = net.address4.network().addr() else {
        return None;
    };
    let size = 1u64 << (32 - u32::from(net.address4.prefix()));
    let used = used(net, None);
    let sites: Vec<&IpNet> = net.devices.iter().flat_map(|d| &d.site_lan).collect();
    // Host 0 is the range and the last one its broadcast.
    (1..size.saturating_sub(1)).find_map(|host| {
        let host = u32::try_from(host).ok()?;
        let four = Ipv4Addr::from(u32::from(start).checked_add(host)?);
        let six = six(net, host);
        let free = |a: IpAddr| !used.contains(&a) && !sites.iter().any(|s| s.contains(a));
        (free(IpAddr::V4(four)) && six.is_none_or(|a| free(IpAddr::V6(a)))).then_some((four, six))
    })
}

fn waiting(ctx: &Ctx) -> Admission {
    Admission::Waiting(Some(Setup {
        hash: ctx.secret,
        until: ctx.now.wall.saturating_add(LINK_SECONDS),
    }))
}

fn active(public: PublicKey) -> Admission {
    Admission::Active(DeviceKey {
        public,
        shared: None,
    })
}

pub(super) fn add(state: &mut State, new: &NewDevice, ctx: &Ctx) -> Done {
    if state.networks.is_empty() {
        return Err(Code::NoNetwork.into());
    }
    if state.server.address.is_none() {
        return Err(Code::AddressNeeded.into());
    }
    let index = match &new.network {
        Some(name) => state.networks.iter().position(|n| &n.name == name),
        None => Some(0),
    }
    .ok_or(refuse(Code::NotFound, "network"))?;
    name_free(state, &new.name, new.person.as_ref(), None)?;
    let exit = new.exit.unwrap_or(state.server.new_device_exit);
    settings_valid(state, &new.access, new.dns, exit)?;
    date_ahead(new.ends, ctx)?;
    let site_lan = site_lan(state, &new.site_lan, None, ctx)?;
    let (id, admission) = match new.key {
        KeyOrLink::Key(key) => {
            key_free(state, key)?;
            (derived_id(&key)?, active(key))
        }
        KeyOrLink::Link => (id_of(&ctx.random)?, waiting(ctx)),
    };
    if devices(state).any(|d| d.id == id) {
        return Err(refuse(Code::KeyInvalid, "public_key"));
    }
    let net = state.networks.get_mut(index).ok_or(Code::NotFound)?;
    let (address4, address6) = free_address(net).ok_or_else(|| {
        let range = net.address4.network().to_string();
        refuse_with(Code::RangeFull, "network", "range", range)
    })?;
    net.devices.push(Device {
        id,
        name: trimmed(&new.name),
        person: new.person.as_ref().map(trimmed),
        note: new.note.as_ref().map(trimmed),
        access: new.access.clone(),
        dns: new.dns,
        exit,
        ends: new.ends,
        address4: Some(address4),
        address6,
        site_lan,
        endpoint: None,
        keepalive: 0,
        old_address: None,
        admission,
    });
    Ok(())
}

pub(super) fn edit(
    state: &mut State,
    id: &DeviceId,
    tag: Etag,
    edit: &DeviceEdit,
    ctx: &Ctx,
) -> Done {
    let (n, d) = at(state, id)?;
    let net = state.networks.get(n).ok_or(Code::NotFound)?;
    let mut device = net.devices.get(d).ok_or(Code::NotFound)?.clone();
    if matches!(tag, Etag::Is(seen) if seen != etag(Tagged::Device(&device))) {
        return Err(Code::ChangedMeanwhile.into());
    }
    if let Some(name) = &edit.name {
        device.name = trimmed(name);
    }
    if let Some(person) = &edit.person {
        device.person = person.as_ref().map(trimmed);
    }
    if edit.name.is_some() || edit.person.is_some() {
        name_free(state, &device.name, device.person.as_ref(), Some(id))?;
    }
    if let Some(note) = &edit.note {
        device.note = note.as_ref().map(trimmed);
    }
    // Only what the edit gives is judged: an adopted file may hold what would not be taken.
    if let Some(access) = &edit.access {
        settings_valid(state, access, DeviceDns::Auto, ExitRef::Direct)?;
        device.access = access.clone();
    }
    if let Some(dns) = edit.dns {
        settings_valid(state, &Access::Everything, dns, ExitRef::Direct)?;
        device.dns = dns;
    }
    if let Some(exit) = edit.exit {
        exit_there(state, exit, "exit")?;
        device.exit = exit;
    }
    if let Some(ends) = edit.ends {
        date_ahead(ends, ctx)?;
        device.ends = ends;
        let ahead = ends.is_none_or(|at| at > ctx.now.wall);
        if let Admission::Ended { key, .. } = &device.admission {
            if ahead {
                device.admission = Admission::Active(key.clone());
            }
        }
    }
    if let Some(ranges) = &edit.site_lan {
        device.site_lan = site_lan(state, ranges, Some(id), ctx)?;
    }
    if let Some(address) = edit.address {
        let host = match net.address4.network().addr() {
            IpAddr::V4(start) => u32::from(address).checked_sub(u32::from(start)),
            IpAddr::V6(_) => None,
        };
        let size = 1u64 << (32 - u32::from(net.address4.prefix()));
        let host = host
            .filter(|&h| h > 0 && u64::from(h) < size - 1)
            .ok_or(refuse(Code::AddressInvalid, "address"))?;
        let six = six(net, host);
        let used = used(net, Some(id));
        if used.contains(&address.into()) || six.is_some_and(|a| used.contains(&a.into())) {
            let mut refusal = refuse(Code::AddressTaken, "address");
            let holds = |d: &&Device| addresses(d).any(|a| a == address);
            if let Some(holder) = net.devices.iter().find(holds) {
                let value = crate::code::Value::Text(holder.name.to_string());
                refusal.values.insert("name".to_owned(), value);
            }
            return Err(refusal);
        }
        device.address4 = Some(address);
        device.address6 = six;
        // It may have had this one as its second.
        let own = [
            IpNet::new(address.into(), 32).ok(),
            six.and_then(|a| IpNet::new(a.into(), 128).ok()),
        ];
        device.site_lan.retain(|n| !own.contains(&Some(*n)));
    }
    let net = state.networks.get_mut(n).ok_or(Code::NotFound)?;
    *net.devices.get_mut(d).ok_or(Code::NotFound)? = device;
    Ok(())
}

/// The devices that a `Who` means; none at all is `not_found`.
fn who(state: &State, who: &Who) -> Result<Vec<DeviceId>, Refusal> {
    let ids: Vec<DeviceId> = match who {
        Who::Device(id) => devices(state)
            .filter(|d| &d.id == id)
            .map(|d| d.id.clone())
            .collect(),
        Who::Person(name) => devices(state)
            .filter(|d| d.person.as_ref().is_some_and(|p| same(p.as_str(), name)))
            .map(|d| d.id.clone())
            .collect(),
    };
    if ids.is_empty() {
        return Err(Code::NotFound.into());
    }
    Ok(ids)
}

pub(super) fn pause(state: &mut State, what: &Who, ctx: &Ctx) -> Done {
    for id in who(state, what)? {
        let device = device(state, &id)?;
        match &device.admission {
            Admission::Active(key) => {
                device.admission = Admission::Paused {
                    key: key.clone(),
                    since: ctx.now.wall,
                };
            }
            // Or its link would let it in after all.
            Admission::Waiting(_) => device.admission = Admission::Waiting(None),
            Admission::Paused { .. } | Admission::Ended { .. } => {}
        }
    }
    Ok(())
}

pub(super) fn resume(state: &mut State, what: &Who, ctx: &Ctx) -> Done {
    let ids = who(state, what)?;
    let mut over = 0;
    for id in &ids {
        let device = device(state, id)?;
        let past = date_ahead(device.ends, ctx).is_err();
        match &device.admission {
            Admission::Ended { .. } => over += 1,
            Admission::Paused { .. } if past => over += 1,
            Admission::Paused { key, .. } => device.admission = Admission::Active(key.clone()),
            Admission::Active(_) | Admission::Waiting(_) => {}
        }
    }
    // Of a person's devices the others come back; if none can, say why.
    if over == ids.len() {
        return Err(refuse(Code::DatePast, "ends"));
    }
    Ok(())
}

pub(super) fn remove(state: &mut State, what: &Who) -> Done {
    let ids = who(state, what)?;
    for net in &mut state.networks {
        net.devices.retain(|d| !ids.contains(&d.id));
    }
    Ok(())
}

pub(super) fn replace(state: &mut State, id: &DeviceId, key: KeyOrLink, ctx: &Ctx) -> Done {
    if let KeyOrLink::Key(key) = key {
        key_free(state, key)?;
    }
    let device = device(state, id)?;
    device.admission = match (key, &device.admission) {
        (KeyOrLink::Link, _) => waiting(ctx),
        (KeyOrLink::Key(public), Admission::Paused { since, .. }) => Admission::Paused {
            key: DeviceKey {
                public,
                shared: None,
            },
            since: *since,
        },
        (KeyOrLink::Key(public), Admission::Ended { since, .. }) => Admission::Ended {
            key: DeviceKey {
                public,
                shared: None,
            },
            since: *since,
        },
        (KeyOrLink::Key(public), _) => active(public),
    };
    device.old_address = None;
    Ok(())
}

pub(super) fn use_link(state: &mut State, code: Hash, key: PublicKey, ctx: &Ctx) -> Done {
    let id = devices(state)
        .find(|d| {
            matches!(&d.admission, Admission::Waiting(Some(s))
                if s.hash == code && s.until > ctx.now.wall)
        })
        .map(|d| d.id.clone())
        .ok_or(Code::LinkGone)?;
    key_free(state, key)?;
    device(state, &id)?.admission = active(key);
    Ok(())
}

fn waiting_device<'a>(state: &'a mut State, id: &DeviceId) -> Result<&'a mut Device, Refusal> {
    let device = device(state, id)?;
    match device.admission {
        Admission::Waiting(_) => Ok(device),
        _ => Err(Code::LinkGone.into()),
    }
}

pub(super) fn new_link(state: &mut State, id: &DeviceId, ctx: &Ctx) -> Done {
    waiting_device(state, id)?.admission = waiting(ctx);
    Ok(())
}

pub(super) fn cancel_link(state: &mut State, id: &DeviceId) -> Done {
    waiting_device(state, id)?.admission = Admission::Waiting(None);
    Ok(())
}

/// Writes down the end of those whose date has passed, by a clock that can be trusted.
pub(super) fn end(state: &mut State, ids: &[DeviceId], ctx: &Ctx) -> Done {
    if !ctx.clock_ok {
        return Err(Code::ClockUnsure.into());
    }
    let due = state.networks.iter_mut().flat_map(|n| &mut n.devices);
    for device in due.filter(|d| ids.contains(&d.id)) {
        if device.ends.is_none_or(|at| at > ctx.now.wall) {
            continue;
        }
        if let Some(key) = device_key(device).cloned() {
            if !matches!(device.admission, Admission::Ended { .. }) {
                device.admission = Admission::Ended {
                    key,
                    since: ctx.now.wall,
                };
            }
        }
    }
    Ok(())
}

pub(super) fn address_seen(state: &mut State, ids: &[DeviceId]) {
    let all = state.networks.iter_mut().flat_map(|n| &mut n.devices);
    for device in all.filter(|d| ids.contains(&d.id)) {
        device.old_address = None;
    }
}

//! What a change means: whether it can cut off the person who asks, what it differs in, and
//! whether a range of a file may get a route.

use std::net::IpAddr;

use crate::model::{Admission, Certificate, Device, Exit, Server, State};
use crate::tunnel::IpNet;
use crate::wire::{Edit, EditKind, Facts, WayIn};

fn devices(state: &State) -> impl Iterator<Item = &Device> {
    state.networks.iter().flat_map(|n| &n.devices)
}

fn cut(was: &Device, is: Option<&Device>) -> bool {
    let Some(is) = is else { return true };
    let admitted = matches!(was.admission, Admission::Active(_));
    (admitted && was.admission != is.admission)
        || (was.address4, was.address6) != (is.address4, is.address6)
        // Who asks may sit in the LAN behind it.
        || was.site_lan.iter().any(|lan| !is.site_lan.contains(lan))
}

/// The ranges whose traffic goes into a tunnel. Without an address to compare with, every LAN
/// of a file counts, and no network of our own: the range of a new one is new to everybody.
fn routed(state: &State, local: bool) -> Vec<IpNet> {
    let mut all = Vec::new();
    for net in state.networks.iter().filter(|n| local || !n.stopped) {
        if !local {
            all.push(net.address4);
            all.extend(net.address6);
        }
        let up = |d: &&Device| local || matches!(d.admission, Admission::Active(_));
        all.extend(net.devices.iter().filter(up).flat_map(|d| &d.site_lan));
    }
    all
}

/// Whether the page is open under a name that it no longer answers to. A bare address and the
/// name of the certificate always work.
fn renamed(was: &Server, is: &Server) -> bool {
    let kept = match &is.certificate {
        Certificate::LetsEncrypt(name) | Certificate::Off(name) => Some(name),
        Certificate::Own => None,
    };
    let name = was.address.as_ref();
    name.is_some_and(|n| n.as_str().parse::<IpAddr>().is_err())
        && name != is.address.as_ref()
        && name != kept
}

/// Whether a change can cut off the person who asks, and so needs "Keep the change" within
/// 60 seconds. A way in without an address counts as every network and every address. A
/// restore, and on OpenWrt every firewall change, the keeper adds: two states do not say them.
pub fn risk(old: &State, new: &State, way_in: &WayIn) -> bool {
    let local = *way_in == WayIn::Local;
    let (was, is) = (&old.server, &new.server);
    if (was.listen, was.reachable, &was.certificate) != (is.listen, is.reachable, &is.certificate)
        || renamed(was, is)
    {
        return true;
    }
    for net in &old.networks {
        let after = new.networks.iter().find(|n| n.name == net.name);
        let through = local || matches!(way_in, WayIn::Network(name, _) if name == &net.name);
        let changed = after.is_none_or(|a| {
            (a.port, a.address4, a.address6, a.engine, &a.key)
                != (net.port, net.address4, net.address6, net.engine, &net.key)
                || (a.stopped && !net.stopped)
        });
        if through && changed {
            return true;
        }
        for device in &net.devices {
            let own = local || matches!(way_in, WayIn::Network(_, id) if id == &device.id);
            let after = after.and_then(|n| n.devices.iter().find(|d| d.id == device.id));
            if own && cut(device, after) {
                return true;
            }
        }
    }
    // A new route that covers where the person is takes the answers with it.
    let before = routed(old, local);
    let mut added = routed(new, local)
        .into_iter()
        .filter(|range| !before.contains(range));
    added.any(|range| match way_in {
        WayIn::Local => true,
        WayIn::Address(from) => range.contains(*from),
        WayIn::Network(_, id) => devices(old).filter(|d| &d.id == id).any(|d| {
            d.address4.is_some_and(|a| range.contains(a.into()))
                || d.address6.is_some_and(|a| range.contains(a.into()))
        }),
    })
}

/// Whether a range of a file may get a route: never a default route, nor one that takes the
/// server's own address or its gateway. The address of the network's own interface, `own`, is not
/// one of them.
pub fn route_allowed(range: IpNet, own: &str, facts: &Facts) -> bool {
    let special = match range.addr() {
        IpAddr::V4(a) => {
            range.prefix() < 8 || a.is_loopback() || a.is_multicast() || a.is_link_local()
        }
        IpAddr::V6(a) => {
            range.prefix() < 16 || a.is_loopback() || a.is_multicast() || a.is_unicast_link_local()
        }
    };
    let addresses = facts
        .links
        .iter()
        .filter(|l| l.name != own)
        .flat_map(|l| l.addresses.iter().map(IpNet::addr));
    let gateways = facts
        .routes
        .iter()
        .filter(|r| r.protocol != 119)
        .filter_map(|r| r.gateway);
    !special && !addresses.chain(gateways).any(|a| range.contains(a))
}

fn edit(kind: EditKind, name: Option<String>) -> Edit {
    Edit { kind, name }
}

/// What differs between two states, for "1 device added".
pub fn difference(old: &State, new: &State) -> Vec<Edit> {
    let mut all = Vec::new();
    let settings = |s: &State, name: &crate::model::IfName| {
        let net = s.networks.iter().find(|n| &n.name == name)?;
        let mut net = net.clone();
        net.devices.clear();
        Some(net)
    };
    let mut names: Vec<_> = old.networks.iter().map(|n| &n.name).collect();
    names.extend(new.networks.iter().map(|n| &n.name));
    names.sort();
    names.dedup();
    for name in names {
        if settings(old, name) != settings(new, name) {
            all.push(edit(EditKind::NetworkChanged, Some(name.to_string())));
        }
    }
    let find = |s: &State, device: &Device| devices(s).find(|d| d.id == device.id).cloned();
    for device in devices(new) {
        let kind = match find(old, device) {
            None => EditKind::DeviceAdded,
            Some(was) if &was != device => EditKind::DeviceChanged,
            Some(_) => continue,
        };
        all.push(edit(kind, Some(device.name.to_string())));
    }
    for device in devices(old).filter(|d| find(new, d).is_none()) {
        all.push(edit(EditKind::DeviceRemoved, Some(device.name.to_string())));
    }
    let mut exits: Vec<&Exit> = old
        .exits
        .iter()
        .filter(|e| !new.exits.contains(e))
        .collect();
    for exit in new.exits.iter().filter(|e| !old.exits.contains(e)) {
        exits.retain(|e| e.id() != exit.id());
        exits.push(exit);
    }
    for exit in exits {
        let name = match exit {
            Exit::File { name, .. } => name.to_string(),
            Exit::ForestVpn { .. } => "ForestVPN".to_owned(),
        };
        all.push(edit(EditKind::ExitChanged, Some(name)));
    }
    if (&old.server, &old.admins, &old.tokens) != (&new.server, &new.admins, &new.tokens) {
        all.push(edit(EditKind::SettingsChanged, None));
    }
    all
}

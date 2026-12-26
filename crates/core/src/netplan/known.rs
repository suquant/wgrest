//! Whose packets a network takes: the addresses of the devices that may connect, and no other.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{addresses, admitted, ranges};
use crate::model::{Admission, Device, State};
use crate::tunnel::IpNet;

/// A range without the narrower ones in it.
fn without(range: IpNet, holes: &[IpNet]) -> Vec<IpNet> {
    let inside: Vec<IpNet> = holes
        .iter()
        .filter(|h| h.overlaps(&range))
        .copied()
        .collect();
    if inside.iter().any(|h| h.prefix() <= range.prefix()) {
        return Vec::new();
    }
    if inside.is_empty() {
        return vec![range];
    }
    let length = range.prefix() + 1;
    let upper: IpAddr = match range.addr() {
        IpAddr::V4(a) => Ipv4Addr::from(u32::from(a) | 1 << (32 - length)).into(),
        IpAddr::V6(a) => Ipv6Addr::from(u128::from(a) | 1 << (128 - length)).into(),
    };
    [range.addr(), upper]
        .into_iter()
        .filter_map(|a| IpNet::new(a, length).ok())
        .flat_map(|half| without(half, &inside))
        .collect()
}

/// Every address from which a device that may connect can speak: its own and all that is behind
/// it, routed or not. As for WireGuard, the narrower range counts: a wide one of an adopted file
/// does not let a paused device in, nor, if the device has an address, the rest of a network.
pub(super) fn known(state: &State) -> Vec<IpNet> {
    let all = |d: &Device| -> Vec<IpNet> {
        let lans = d.site_lan.iter().map(IpNet::network);
        addresses(d).chain(lans).collect()
    };
    let devices = state.networks.iter().flat_map(|n| &n.devices);
    let shut: Vec<IpNet> = devices
        .filter(|d| !matches!(d.admission, Admission::Active(_)))
        .flat_map(all)
        .collect();
    let networks: Vec<IpNet> = state
        .networks
        .iter()
        .flat_map(|n| ranges(state, n))
        .map(|r| r.network())
        .collect();
    let mut out = Vec::new();
    for (_, device) in admitted(state) {
        for range in all(device) {
            let v6 = range.addr().is_ipv6();
            if v6 && !state.server.ipv6 {
                continue;
            }
            let has = addresses(device).any(|a| a.addr().is_ipv6() == v6);
            let holes: Vec<IpNet> = shut
                .iter()
                .chain(networks.iter().filter(|_| has))
                .filter(|h| h.prefix() > range.prefix() && h.overlaps(&range))
                .copied()
                .collect();
            out.extend(without(range, &holes));
        }
    }
    out
}

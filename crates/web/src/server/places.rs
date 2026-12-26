//! How many connections there may be, and of whom.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

/// Connections in all.
const CONNECTIONS: usize = 128;
/// Of those, what is kept for requests through the VPN.
const KEPT_INSIDE: usize = 16;
/// Connections of one address, or one IPv6 /64. A browser takes up to 6, and the browsers behind
/// one router share an address.
const PER_ADDRESS: u32 = 32;

/// What one browser takes.
const BROWSER: u32 = 6;

/// Who holds a connection.
#[derive(Debug, Default)]
pub(super) struct Taken {
    pub(super) all: usize,
    outside: usize,
    by_address: HashMap<IpAddr, u32>,
}

#[derive(Debug, Default)]
pub(crate) struct Places(pub(super) Mutex<Taken>);

/// One connection's place, free again once dropped.
#[derive(Debug)]
pub(crate) struct Place {
    places: Arc<Places>,
    address: IpAddr,
    inside: bool,
}

/// What counts as one address.
fn counted(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => {
            let prefix = u128::from(ip) & (u128::MAX << 64);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
        ip => ip,
    }
}

impl Places {
    /// A place for one more connection from `ip`, if there is one. `inside` came through the
    /// VPN; `capped` is false for a proxy, which stands for everybody.
    pub(crate) fn take(self: &Arc<Self>, ip: IpAddr, inside: bool, capped: bool) -> Option<Place> {
        let address = counted(ip);
        let mut taken = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if taken.all >= CONNECTIONS || (!inside && taken.outside >= CONNECTIONS - KEPT_INSIDE) {
            return None;
        }
        let held = taken.by_address.get(&address).copied().unwrap_or(0);
        // The last ones are for whoever has few, or one device could take all that is kept.
        let few = taken.all >= CONNECTIONS - KEPT_INSIDE;
        if capped && held >= if few { BROWSER } else { PER_ADDRESS } {
            return None;
        }
        taken.by_address.insert(address, held + 1);
        taken.all += 1;
        taken.outside += usize::from(!inside);
        Some(Place {
            places: self.clone(),
            address,
            inside,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let lock = self.places.0.lock();
        let mut taken = lock.unwrap_or_else(PoisonError::into_inner);
        taken.all -= 1;
        taken.outside -= usize::from(!self.inside);
        if let Some(held) = taken.by_address.get_mut(&self.address) {
            *held -= 1;
            if *held == 0 {
                taken.by_address.remove(&self.address);
            }
        }
    }
}

#[cfg(test)]
mod tests;

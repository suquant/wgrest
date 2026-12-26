//! What must be sent to an engine: only what differs, so that a device that stays is not touched.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Admission, EngineKind, Network};
use crate::tunnel::{
    IpNet, Now, Obfuscation, Op, Peer, PostQuantum, PublicKey, QuantumPolicy, Seen, SeenPeer,
    Tunnel,
};

/// Seconds after which a handshake says nothing about where a device is.
const QUIET: u64 = 180;

/// The network as its engine should have it: the devices that may connect, and no other.
pub fn tunnel(net: &Network) -> Tunnel {
    let peers = net.devices.iter().filter_map(|device| {
        let Admission::Active(key) = &device.admission else {
            return None;
        };
        let mut allowed: Vec<IpNet> = Vec::new();
        allowed.extend(device.address4.and_then(|a| IpNet::new(a.into(), 32).ok()));
        allowed.extend(device.address6.and_then(|a| IpNet::new(a.into(), 128).ok()));
        allowed.extend(&device.site_lan);
        Some(Peer {
            key: key.public,
            shared: key.shared.clone(),
            allowed,
            endpoint: device.endpoint.as_ref().and_then(|e| e.parse().ok()),
            keepalive: device.keepalive,
        })
    });
    Tunnel {
        key: net.key.clone(),
        port: net.port,
        policy: (net.engine == EngineKind::Fvpnq).then_some(QuantumPolicy {
            obfuscation: Obfuscation::Auto,
            post_quantum: PostQuantum::Respond,
        }),
        peers: peers.collect(),
    }
}

// An engine has one device for a key, the last of them, as `wg setconf` does. It keeps a range
// without its host bits and gives it one owner, the last device that claims it. A shared key of
// zeros is none. Ask for what it can hold, or the same devices would be written for ever.
fn owned(peers: &[Peer]) -> Vec<Peer> {
    let (mut keys, mut taken) = (BTreeSet::new(), BTreeSet::new());
    let last_first = peers.iter().rev().filter(|peer| keys.insert(peer.key));
    let mut owned: Vec<Peer> = last_first.cloned().collect();
    for peer in &mut owned {
        peer.allowed = peer
            .allowed
            .iter()
            .map(IpNet::network)
            .filter(|range| taken.insert(*range))
            .collect();
        peer.shared = peer.shared.take().filter(|k| *k.expose() != [0; 32]);
    }
    owned.reverse();
    owned
}

// Without the endpoint, which moves with its device. An engine says ranges in its own order.
fn same(want: &Peer, seen: &Peer) -> bool {
    let ranges = |peer: &Peer| {
        let mut all: Vec<IpNet> = peer.allowed.iter().map(IpNet::network).collect();
        all.sort_unstable();
        all
    };
    want.shared == seen.shared && want.keepalive == seen.keepalive && ranges(want) == ranges(seen)
}

/// The device to write, or none if the engine has it already. Writing replaces it whole, so it
/// carries where the engine last saw it, unless that is old and an address is set for it.
fn put(mut want: Peer, seen: Option<&SeenPeer>, every: bool, now: Now) -> Option<Peer> {
    let Some(seen) = seen else {
        return Some(want);
    };
    let quiet = seen
        .handshake
        .is_none_or(|at| now.wall.saturating_sub(at) > QUIET);
    let moved = quiet && want.endpoint.is_some() && want.endpoint != seen.peer.endpoint;
    if !every && !moved && same(&want, &seen.peer) {
        return None;
    }
    want.endpoint = if quiet {
        want.endpoint.or(seen.peer.endpoint)
    } else {
        seen.peer.endpoint.or(want.endpoint)
    };
    Some(want)
}

/// The ops that make `seen` into `want`: removals first.
pub fn diff(want: &Tunnel, seen: &Seen, now: Now) -> Vec<Op> {
    let mut ops = Vec::new();
    if want.key.public() != Ok(seen.key) {
        ops.push(Op::Key(want.key.clone()));
    }
    if want.port != seen.port {
        ops.push(Op::Port(want.port));
    }
    ops.extend(
        want.policy
            .filter(|p| seen.policy != Some(*p))
            .map(Op::Policy),
    );
    // An engine applies post-quantum only to devices written after the change.
    let every = matches!(
        (want.policy, seen.policy),
        (Some(want), Some(seen)) if want.post_quantum != seen.post_quantum
    );
    let wanted: BTreeSet<PublicKey> = want.peers.iter().map(|p| p.key).collect();
    let have: BTreeMap<PublicKey, &SeenPeer> = seen.peers.iter().map(|p| (p.peer.key, p)).collect();
    ops.extend(
        have.keys()
            .filter(|key| !wanted.contains(key))
            .map(|key| Op::Drop(*key)),
    );
    ops.extend(
        owned(&want.peers)
            .into_iter()
            .filter_map(|peer| {
                let seen = have.get(&peer.key).copied();
                put(peer, seen, every, now)
            })
            .map(Op::Put),
    );
    ops
}

#[cfg(test)]
mod tests;

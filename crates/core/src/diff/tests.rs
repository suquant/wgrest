use std::time::Duration;

use super::*;
use crate::conf;
use crate::conf::tests::{bundle, key, wg0};
use crate::tunnel::{IpNet, Peer, SeenPeer};

const NOW: Now = Now {
    wall: 0,
    boot: Duration::ZERO,
};

fn want() -> Tunnel {
    let text = format!(
        "{}[Peer]\nPublicKey = {}\nAllowedIPs = 10.86.12.2/32, fd4c:91e2:77a0::2/128\n\
         #~ [Peer]\n#~ # State = paused\n#~ PublicKey = {}\n#~ AllowedIPs = 10.86.12.3/32\n",
        wg0(),
        key(3),
        key(4)
    );
    let (state, _) = conf::state(&bundle(&[("wireguard/wg0.conf", &text)]));
    tunnel(&state.networks[0])
}

fn seen(tunnel: &Tunnel) -> Seen {
    Seen {
        key: tunnel.key.public().unwrap(),
        port: tunnel.port,
        policy: None,
        peers: tunnel
            .peers
            .iter()
            .map(|peer| SeenPeer {
                peer: peer.clone(),
                handshake: Some(1),
                rx: 2,
                tx: 3,
                quantum: None,
            })
            .collect(),
    }
}

#[test]
fn only_devices_that_may_connect_are_in_the_tunnel() {
    let want = want();
    assert_eq!(want.peers.len(), 1);
    assert_eq!(want.peers[0].allowed.len(), 2);
}

#[test]
fn equal_states_need_nothing_whatever_the_order_and_endpoint() {
    let want = want();
    let mut seen = seen(&want);
    seen.peers[0].peer.allowed.reverse();
    seen.peers[0].peer.endpoint = Some("192.0.2.1:5".parse().unwrap());
    assert_eq!(diff(&want, &seen, NOW), []);
}

#[test]
fn only_what_differs_is_sent() {
    let want = want();
    let mut other = seen(&want);
    other.port = 1;
    other.peers[0].peer.allowed.pop();
    let stranger = Peer {
        key: key(9).try_into().unwrap(),
        shared: None,
        allowed: Vec::new(),
        endpoint: None,
        keepalive: 0,
    };
    other.peers.push(SeenPeer {
        peer: stranger.clone(),
        handshake: None,
        rx: 0,
        tx: 0,
        quantum: None,
    });
    assert_eq!(
        diff(&want, &other, NOW),
        [
            Op::Port(want.port),
            Op::Drop(stranger.key),
            Op::Put(want.peers[0].clone())
        ]
    );
}

fn later(seconds: u64) -> Now {
    Now {
        wall: seconds,
        boot: Duration::ZERO,
    }
}

#[test]
fn a_site_is_dialled_again_only_after_its_handshake_is_old() {
    let mut want = want();
    want.peers[0].endpoint = Some("192.0.2.1:51820".parse().unwrap());
    let mut there = seen(&want);
    there.peers[0].peer.endpoint = Some("198.51.100.7:9".parse().unwrap());
    there.peers[0].handshake = Some(1000);
    assert_eq!(diff(&want, &there, later(1180)), []);
    assert_eq!(
        diff(&want, &there, later(1181)),
        [Op::Put(want.peers[0].clone())]
    );
    there.peers[0].handshake = None;
    assert_eq!(
        diff(&want, &there, later(5)),
        [Op::Put(want.peers[0].clone())]
    );
}

// Writing a device replaces it, so what the engine has learned goes along.
#[test]
fn a_changed_device_keeps_the_endpoint_it_was_seen_at() {
    let mut want = want();
    let mut there = seen(&want);
    let at = Some("198.51.100.7:9".parse().unwrap());
    there.peers[0].peer.endpoint = at;
    want.peers[0].keepalive = 25;
    let mut put = want.peers[0].clone();
    put.endpoint = at;
    assert_eq!(diff(&want, &there, NOW), [Op::Put(put)]);
}

#[test]
fn a_change_of_post_quantum_puts_every_device() {
    use crate::tunnel::{Obfuscation, PostQuantum, QuantumPolicy};
    let policy = |post_quantum| {
        Some(QuantumPolicy {
            obfuscation: Obfuscation::Auto,
            post_quantum,
        })
    };
    let mut want = want();
    want.policy = policy(PostQuantum::Require);
    let mut there = seen(&want);
    there.policy = policy(PostQuantum::Respond);
    assert_eq!(
        diff(&want, &there, NOW),
        [
            Op::Policy(want.policy.unwrap()),
            Op::Put(want.peers[0].clone())
        ]
    );
}

#[test]
fn a_network_on_fvpnq_answers_post_quantum_and_one_on_the_kernel_has_no_policy() {
    use crate::model::EngineKind;
    use crate::tunnel::{Obfuscation, PostQuantum, QuantumPolicy};
    let (state, _) = conf::state(&bundle(&[("wireguard/wg0.conf", &wg0())]));
    let mut net = state.networks[0].clone();
    assert_eq!(tunnel(&net).policy, None);
    net.engine = EngineKind::Fvpnq;
    assert_eq!(
        tunnel(&net).policy,
        Some(QuantumPolicy {
            obfuscation: Obfuscation::Auto,
            post_quantum: PostQuantum::Respond,
        })
    );
}

// `wg` takes a shared key of zeros for none, and reads none back.
#[test]
fn a_shared_key_of_zeros_is_none() {
    let mut want = want();
    let there = seen(&want);
    want.peers[0].shared = Some(crate::tunnel::SecretKey::new([0; 32]));
    assert_eq!(diff(&want, &there, NOW), []);
}

// A file written by hand can hold one key twice; an engine has it once.
#[test]
fn of_two_devices_with_one_key_the_last_stands() {
    let mut want = want();
    let mut again = want.peers[0].clone();
    again.keepalive = 25;
    want.peers.push(again.clone());
    let mut there = seen(&want);
    there.peers.remove(0);
    assert_eq!(diff(&want, &there, NOW), []);
    there.peers.clear();
    assert_eq!(diff(&want, &there, NOW), [Op::Put(again)]);
}

fn address(n: u8, len: u8) -> IpNet {
    IpNet::new(std::net::Ipv4Addr::new(10, 0, n, 7).into(), len).unwrap()
}

/// What an engine does with the ops: a device is replaced whole, and a range has one owner.
fn apply(seen: &mut Seen, ops: &[Op]) {
    for op in ops {
        match op {
            Op::Key(key) => seen.key = key.public().unwrap(),
            Op::Port(port) => seen.port = *port,
            Op::Policy(policy) => seen.policy = Some(*policy),
            Op::Drop(key) => seen.peers.retain(|p| p.peer.key != *key),
            Op::Put(peer) => {
                let mut peer = peer.clone();
                peer.allowed = peer.allowed.iter().map(IpNet::network).collect();
                seen.peers.retain(|p| p.peer.key != peer.key);
                for other in &mut seen.peers {
                    other.peer.allowed.retain(|r| !peer.allowed.contains(r));
                }
                seen.peers.push(SeenPeer {
                    peer,
                    handshake: None,
                    rx: 0,
                    tx: 0,
                    quantum: None,
                });
            }
        }
    }
}

mod random {
    use proptest::prelude::*;

    use super::*;

    fn peer() -> impl Strategy<Value = Peer> {
        let range = (0..4u8, prop_oneof![Just(16u8), Just(24), Just(32)]);
        (
            1..6u8,
            proptest::collection::vec(range, 0..4),
            proptest::option::of(1..3u16),
            0..2u16,
        )
            .prop_map(|(n, ranges, endpoint, keepalive)| Peer {
                key: crate::tunnel::SecretKey::new([n; 32]).public().unwrap(),
                shared: None,
                allowed: ranges.into_iter().map(|(n, l)| address(n, l)).collect(),
                endpoint: endpoint.map(|port| ([192, 0, 2, 1], port).into()),
                keepalive,
            })
    }

    fn peers() -> impl Strategy<Value = Vec<Peer>> {
        proptest::collection::vec(peer(), 0..5).prop_map(|mut peers| {
            peers.sort_by_key(|p| p.key);
            peers.dedup_by_key(|p| p.key);
            peers
        })
    }

    proptest! {
        #[test]
        fn what_diff_says_leaves_nothing_to_do(want in peers(), had in peers()) {
            let base = super::want();
            let mut there = seen(&Tunnel { peers: Vec::new(), ..base.clone() });
            apply(&mut there, &had.into_iter().map(Op::Put).collect::<Vec<_>>());
            let want = Tunnel { peers: want, ..base };
            let ops = diff(&want, &there, NOW);
            apply(&mut there, &ops);
            prop_assert_eq!(diff(&want, &there, NOW), []);
        }
    }
}

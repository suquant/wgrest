use std::net::IpAddr;

use wgrest_core::model::IfName;
use wgrest_core::tunnel::{IpNet, Op, Peer, PublicKey, SecretKey};

use super::*;

fn net() -> IfName {
    "wg0".parse().unwrap()
}

fn public(n: u8) -> PublicKey {
    SecretKey::new([n; 32]).public().unwrap()
}

fn peer(n: u8, endpoint: Option<&str>, shared: bool) -> Peer {
    let ip = |text: &str| IpNet::new(text.parse::<IpAddr>().unwrap(), 32).unwrap();
    Peer {
        key: public(n),
        shared: shared.then(|| SecretKey::new([7; 32])),
        allowed: vec![ip("10.0.0.2"), "fd00::2/128".parse().unwrap()],
        endpoint: endpoint.map(|e| e.parse().unwrap()),
        keepalive: 25,
    }
}

/// A set message carries the same attributes as a dump, so the reader reads it back.
fn read_back(messages: Vec<Vec<u8>>) -> Vec<SeenPeer> {
    let mut device = Dump::default();
    for message in messages {
        device.add(&Keys::default(), &message[16..]);
    }
    device.peers
}

#[test]
fn what_is_put_is_what_is_read() {
    let peers = [
        peer(1, Some("192.0.2.1:5000"), true),
        peer(2, Some("[2001:db8::1]:6000"), false),
    ];
    let ops = peers.clone().map(Op::Put);
    let seen = read_back(messages(7, &net(), &ops).unwrap());
    assert_eq!(
        seen.iter().map(|s| s.peer.clone()).collect::<Vec<_>>(),
        peers
    );
}

#[test]
fn many_devices_go_in_pieces_and_none_is_ever_replaced_as_a_whole() {
    let mut ops: Vec<Op> = (1..=120).map(|n| Op::Put(peer(n, None, false))).collect();
    ops.insert(0, Op::Port(51820));
    ops.insert(0, Op::Key(SecretKey::new([9; 32])));
    ops.push(Op::Drop(public(200)));
    let all = messages(7, &net(), &ops).unwrap();
    assert_eq!(all.len(), 3);
    for message in &all {
        // WGDEVICE_A_FLAGS, where "replace all peers" would be.
        assert!(attrs(&message[20..]).all(|(kind, _)| kind != 5));
    }
    assert_eq!(read_back(all).len(), 121);
}

#[test]
fn a_device_split_over_two_messages_is_one_device() {
    let mut first = peer(1, None, false);
    let mut second = first.clone();
    second.allowed = vec![first.allowed.remove(1)];
    let messages: Vec<Vec<u8>> = [first, second]
        .into_iter()
        .flat_map(|p| messages(7, &net(), &[Op::Put(p)]).unwrap())
        .collect();
    let seen = read_back(messages);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].peer.allowed.len(), 2);
}

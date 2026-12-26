//! A change of a network's range over files made elsewhere.

use super::*;

fn refused(state: &State, what: &Change) -> Code {
    change(state, what, &ctx()).unwrap_err().code
}

/// A file taken over with a single address for the server: its peers read as sites until the
/// range is wide enough to hold them.
#[test]
fn a_range_made_wider_takes_in_the_addresses_of_its_own_peers() {
    for server in ["10.13.13.1", "10.13.13.5"] {
        let wg = format!(
            "[Interface]\n# Adopted = none\nPrivateKey = {}\nAddress = {server}/32\nListenPort = 51820\n\n\
             [Peer]\nPublicKey = {}\nAllowedIPs = 10.13.13.2/32, 192.168.9.0/24\n",
            key(1),
            key(3)
        );
        let raw = bundle(&[("wireguard/wg0.conf", &wg), ("wgrest.conf", &settings())]);
        let (state, broken) = conf::state(&raw);
        assert_eq!(broken, []);
        let widen = |range: &str| Change::EditNetwork {
            name: "wg0".parse().unwrap(),
            etag: Etag::Any,
            edit: NetworkEdit {
                range: Some(net(range)),
                ..Default::default()
            },
        };
        // The LAN behind the peer stays a LAN.
        assert_eq!(refused(&state, &widen("192.168.0.0/16")), Code::RangeClash);
        let (raw, state) = apply(&raw, &state, &widen("10.13.13.0/24"));
        let net0 = &state.networks[0];
        assert_eq!(net0.address4, net(&format!("{server}/24")));
        assert_eq!(
            net0.devices[0].address4,
            Some("10.13.13.2".parse().unwrap())
        );
        assert_eq!(net0.devices[0].site_lan, [net("192.168.9.0/24")]);
        let (_, state) = apply(&raw, &state, &add("phone", 4));
        let next = if server.ends_with('1') { 3 } else { 1 };
        assert_eq!(
            state.networks[0].devices[1].address4,
            Some(std::net::Ipv4Addr::new(10, 13, 13, next))
        );
        let plan = crate::netplan::plan(&state, &ctx().facts);
        let routed = |to: &str| plan.routes.iter().any(|r| r.dest == net(to));
        assert!(routed("192.168.9.0/24") && !routed("10.13.13.2/32"));
    }
}

/// A taken-over file: the server's address and what each peer is allowed.
fn taken_over(server: &str, peers: &[&str]) -> Option<(Bundle, State)> {
    let mut wg = format!(
        "[Interface]\n# Adopted = none\nPrivateKey = {}\nAddress = {server}\nListenPort = 51820\n",
        key(1)
    );
    for (n, allowed) in (3..).zip(peers) {
        wg += &format!("\n[Peer]\nPublicKey = {}\nAllowedIPs = {allowed}\n", key(n));
    }
    let raw = bundle(&[("wireguard/wg0.conf", &wg), ("wgrest.conf", &settings())]);
    let (state, broken) = conf::state(&raw);
    broken.is_empty().then_some((raw, state))
}

fn to(range: &str) -> Change {
    Change::EditNetwork {
        name: "wg0".parse().unwrap(),
        etag: Etag::Any,
        edit: NetworkEdit {
            range: Some(net(range)),
            ..Default::default()
        },
    }
}

#[test]
fn a_range_that_would_hold_an_address_twice_is_refused() {
    let cases: &[(&str, &[&str], &str)] = &[
        // A second single address: a moved device's, the server's, the last number.
        (
            "10.8.0.1/24",
            &["10.8.0.2/32", "10.9.0.5/32, 10.9.0.2/32"],
            "10.9.0.0/24",
        ),
        ("10.8.0.1/24", &["10.9.0.5/32, 10.9.0.1/32"], "10.9.0.0/24"),
        (
            "10.13.13.1/32",
            &["10.13.13.2/32, 10.13.13.3/32", "10.13.13.4/32"],
            "10.13.13.0/24",
        ),
        (
            "10.13.13.1/32",
            &["10.13.13.2/32, 10.13.13.255/32"],
            "10.13.13.0/24",
        ),
        (
            "10.50.0.1/32",
            &["10.13.13.2/32, 10.13.13.1/32"],
            "10.13.13.0/24",
        ),
        (
            "10.13.13.1/24",
            &["10.13.13.2/32, 10.13.13.3/32"],
            "10.13.0.0/16",
        ),
        // The only single address: a moved device's, the server's, the first and last number.
        (
            "10.8.0.1/24",
            &["10.8.0.2/32", "10.9.0.2/32"],
            "10.9.0.0/24",
        ),
        ("10.8.0.1/24", &["10.9.0.1/32"], "10.9.0.0/24"),
        ("10.13.13.1/32", &["10.13.13.0/32"], "10.13.13.0/24"),
        ("10.13.13.1/32", &["10.13.13.255/32"], "10.13.13.0/24"),
        // A device on the number that becomes the last.
        ("10.8.0.1/24", &["10.8.0.3/32"], "10.9.0.0/30"),
        // LANs behind a device.
        (
            "10.13.13.1/32",
            &["10.13.13.2/32, 10.13.13.128/25"],
            "10.13.13.0/24",
        ),
        (
            "10.13.13.1/32",
            &["10.13.13.2/32, 0.0.0.0/0"],
            "10.13.13.0/24",
        ),
    ];
    for (server, peers, range) in cases {
        let (_, state) = taken_over(server, peers).unwrap();
        assert_eq!(
            refused(&state, &to(range)),
            Code::RangeClash,
            "{server} {peers:?} -> {range}"
        );
    }
    // No number for one of them, or not numbers enough for all.
    for (peers, range) in [
        (&["10.8.0.9/32"][..], "10.9.0.0/29"),
        (&["10.8.0.2/32", "10.8.0.3/32"], "10.9.0.0/30"),
    ] {
        let (_, state) = taken_over("10.8.0.1/24", peers).unwrap();
        assert_eq!(refused(&state, &to(range)), Code::RangeFull, "{peers:?}");
    }
}

#[test]
fn every_accepted_change_of_range_leaves_each_address_to_one() {
    let servers = ["10.8.0.1/24", "10.8.0.1/32", "10.9.0.1/32"];
    let peers = [
        "10.8.0.2/32",
        "10.9.0.2/32",
        "10.9.0.1/32",
        "10.9.0.5/32, 10.9.0.2/32",
        "10.8.0.3/32, 10.9.0.0/25",
        "10.9.0.255/32",
        "10.9.0.0/32",
        "192.168.9.0/24, 10.9.0.6/32",
    ];
    let ranges = [
        "10.9.0.0/24",
        "10.9.0.0/30",
        "10.8.0.0/16",
        "10.8.0.0/24",
        "10.50.0.0/24",
        "10.0.0.0/8",
    ];
    let mut accepted = 0;
    for server in servers {
        for first in peers {
            for second in peers {
                let Some((raw, state)) = taken_over(server, &[first, second]) else {
                    continue;
                };
                for range in ranges {
                    if change(&state, &to(range), &ctx()).is_err() {
                        continue;
                    }
                    accepted += 1;
                    let case = format!("{server} {first} | {second} -> {range}");
                    // `apply` reads the written files back and compares.
                    let (_, new) = apply(&raw, &state, &to(range));
                    let network = &new.networks[0];
                    let own = network.address4.network();
                    let mut held = std::collections::BTreeSet::from([network.address4.addr()]);
                    for device in &network.devices {
                        if let Some(a) = device.address4 {
                            assert!(held.insert(a.into()), "{case}: {a} twice");
                        }
                        let inside = device.site_lan.iter().find(|lan| lan.overlaps(&own));
                        assert_eq!(inside, None, "{case}");
                    }
                }
            }
        }
    }
    assert!(accepted > 100, "{accepted}");
}

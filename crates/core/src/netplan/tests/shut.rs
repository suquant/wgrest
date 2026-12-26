//! Who is shut out: a device that may not connect, the uplink's network, a kernel without IPv6.

use super::*;

#[test]
fn only_admitted_devices_and_what_is_behind_them_are_known() {
    let mut state = example();
    let devices = &mut state.networks[0].devices;
    let key = DeviceKey {
        public: PublicKey::new([3; 32]).unwrap(),
        shared: None,
    };
    devices[1].admission = Admission::Paused { key, since: 1 };
    // Without a route, and with one range inside another: still its own.
    devices[0].site_lan = vec![
        net("192.168.50.0/24"),
        net("192.168.0.0/16"),
        net("10.9.9.9/32"),
        net("fd50::/64"),
    ];
    state.networks[0].routes = false;
    let text = plan(&state, &home()).nft;
    assert_eq!(
        elements_of(&text, "known4"),
        ["10.9.9.9", "10.86.12.2", "10.86.12.4", "192.168.0.0/16"]
    );
    assert_eq!(
        elements_of(&text, "known6"),
        ["fd4c:91e2:77a0::2", "fd4c:91e2:77a0::4", "fd50::/64"]
    );
    for chain in ["chain guard", "chain arrived"] {
        let mut lines = text.lines().skip_while(|l| !l.contains(chain)).skip(1);
        let first = lines.next().unwrap();
        assert!(
            first.contains(r#"iifname "wg0" ip saddr != @known4 counter drop"#),
            "{chain}: {first}"
        );
        let second = lines.next().unwrap();
        assert!(
            second.contains(
                r#"iifname "wg0" ip6 saddr != @known6 ip6 saddr != fe80::/10 counter drop"#
            ),
            "{chain}: {second}"
        );
    }
}

/// Whether a set of ranges holds an address.
fn holds(text: &str, set: &str, address: &str) -> bool {
    let address: IpAddr = address.parse().unwrap();
    elements_of(text, set).iter().any(|e| {
        let whole = if address.is_ipv4() { 32 } else { 128 };
        let range = e.parse().or(format!("{e}/{whole}").parse::<IpNet>());
        range.unwrap().contains(address)
    })
}

#[test]
fn a_wide_range_of_an_adopted_device_is_known_but_for_what_is_not_its_own() {
    let mut state = example();
    let devices = &mut state.networks[0].devices;
    let key = DeviceKey {
        public: PublicKey::new([3; 32]).unwrap(),
        shared: None,
    };
    devices[1].admission = Admission::Paused { key, since: 1 };
    devices[1].site_lan = vec![net("192.168.50.0/24"), net("fd50::/64")];
    devices[2].site_lan = vec![net("0.0.0.0/0"), net("::/0"), net("10.0.0.0/8")];
    let known = |state: &State, address: &str| {
        let set = if address.contains(':') {
            "known6"
        } else {
            "known4"
        };
        holds(&plan(state, &home()).nft, set, address)
    };
    let everywhere = [
        "8.8.8.8",
        "0.0.0.1",
        "255.1.1.1",
        "10.9.9.9",
        "10.86.13.1",
        "2001:db8::1",
        "ff::1",
    ];
    let paused = ["10.86.12.3", "192.168.50.7", "fd4c:91e2:77a0::3", "fd50::7"];
    for address in everywhere
        .iter()
        .chain(&["10.86.12.4", "fd4c:91e2:77a0::4"])
    {
        assert!(known(&state, address), "{address}");
    }
    // Nor one that was removed, or has another address by now.
    for address in paused.iter().chain(&["10.86.12.77", "fd4c:91e2:77a0::77"]) {
        assert!(!known(&state, address), "{address}");
    }
    // Its file names no address of its own: every one that is nobody else's may be its.
    state.networks[0].devices[2].address4 = None;
    state.networks[0].devices[2].address6 = None;
    for address in everywhere
        .iter()
        .chain(&["10.86.12.77", "fd4c:91e2:77a0::77"])
    {
        assert!(known(&state, address), "{address}");
    }
    for address in paused {
        assert!(!known(&state, address), "{address}");
    }
    // A part of the network's range, and the whole of it.
    for range in ["10.86.12.128/25", "10.86.12.0/24"] {
        state.networks[0].devices[2].site_lan = vec![net(range)];
        assert!(known(&state, "10.86.12.200"), "{range}");
        assert!(!known(&state, "10.86.12.3"), "{range}");
    }
}

#[test]
fn the_uplinks_network_opens_nothing_unless_the_lan_is_routed() {
    let closed = |state: &State, facts: &Facts| -> Vec<String> {
        plan(state, facts)
            .nft
            .lines()
            .filter(|l| l.contains("iifname") && l.contains("oifname"))
            .filter_map(|l| l.split_once(" ct state"))
            .map(|(start, _)| start.trim().to_owned())
            .collect()
    };
    let mut state = example();
    assert_eq!(closed(&state, &home()), [r#"iifname "eth0" oifname "wg0""#]);
    let mut facts = home();
    // IPv6 may come in by another line.
    facts.routes.push(route("::/0", "he6", None));
    assert_eq!(
        closed(&state, &facts),
        [r#"iifname { "eth0", "he6" } oifname "wg0""#]
    );
    // Two cards in one LAN, or a tunnel of somebody else with the better metric.
    facts.routes.push(RouteFact {
        metric: 600,
        ..route("0.0.0.0/0", "wlan0", Some("192.168.1.1"))
    });
    // The way out through a device of ours, and a default route that has no interface.
    facts.routes.push(route("0.0.0.0/0", "wg0", None));
    facts.routes.push(route("::/0", "", None));
    facts.routes.push(route("::/0", "lo", None));
    assert_eq!(
        closed(&state, &facts),
        [r#"iifname { "eth0", "he6", "wlan0" } oifname "wg0""#]
    );
    facts.routes = vec![route("0.0.0.0/0", "", None)];
    assert!(closed(&state, &facts).is_empty());
    assert_eq!(uplink(&facts), None);
    // While there is no uplink.
    assert!(closed(&state, &Facts::default()).is_empty());
    state.networks[0].lan = LanMode::Routed;
    assert!(closed(&state, &home()).is_empty());
}

#[test]
fn a_kernel_without_ipv6_gets_the_plan_of_ipv6_off() {
    let mut facts = home();
    facts.no_ipv6 = true;
    let mut off = example();
    off.server.ipv6 = false;
    assert_eq!(plan(&example(), &facts), plan(&off, &home()));
}

#[test]
fn what_an_exit_answers_has_no_other_way_unless_app_devices_need_one() {
    let drops = |r: &&Rule| r.table == 0;
    let shut = |state: &State| plan(state, &home()).rules.iter().filter(drops).count();
    assert_eq!(shut(&example()), 4);
    let mut state = example();
    state.server.forestvpn_apps = true;
    assert_eq!(shut(&state), 2);
    // `Table` in a file: the way to its devices may stand in a table that we do not know.
    state.networks[0].routes = false;
    assert_eq!(shut(&state), 0);
}

#[test]
fn what_the_server_sends_from_an_exits_address_goes_to_that_exit() {
    let locked = |facts: &Facts| -> Vec<String> {
        let rules = plan(&example(), facts).rules;
        let all = rules.iter().filter(|r| r.iif.as_deref() == Some("lo"));
        all.map(|r| format!("{} {}", r.from.unwrap(), r.table))
            .collect()
    };
    let mut facts = with_fvpn0(home());
    assert_eq!(
        locked(&facts),
        [
            "10.64.99.2/32 7101",
            "fc00:bbbb::2/128 7101",
            "100.80.0.9/32 7100",
            "100.64.9.7/32 7100",
            "fd32:8e7a:a6e0::9/128 7100",
            "fd6f:58bc:68f8::7/128 7100",
        ]
    );
    // An address that a card of the server has as well is the server's own way out.
    facts.links[1].addresses.push(net("10.64.99.2/24"));
    assert!(!locked(&facts).contains(&"10.64.99.2/32 7101".to_owned()));
}

// Else nobody could reach it to take a network over, nor after the last one was removed.
#[test]
fn without_a_network_ufw_lets_the_page_in_and_nothing_else_is_added() {
    let mut state = example();
    state.server.other_firewalls = OtherFirewalls::Manage;
    state.networks.clear();
    let mut facts = home();
    facts.firewalls = vec![
        FirewallFound::Docker { ipv6: true },
        FirewallFound::Ufw,
        FirewallFound::Firewalld {
            zone: "public".to_owned(),
        },
    ];
    let rules = plan(&state, &facts).neighbours;
    let said: Vec<String> = rules.iter().map(|r| r.add.join(" ")).collect();
    assert_eq!(said, ["allow 443/tcp comment wgrest"]);
    state.server.reachable = Reachable::Vpn;
    assert!(plan(&state, &facts).neighbours.is_empty());
}

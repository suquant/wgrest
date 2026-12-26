use super::*;
use crate::model::{
    Access, Admission, Device, DeviceDns, DeviceId, DeviceKey, EngineKind, Exit, LanMode, Network,
    OtherFirewalls, ProviderFile, Reachable, ServerDns, StartedBy, WhenDown,
};
use crate::tunnel::{PublicKey, SecretKey};
use crate::wire::{FirewallFound, LinkFact, RouteFact};

mod shut;

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

fn device(n: u8, exit: ExitRef) -> Device {
    Device {
        id: format!("device0{n}").parse::<DeviceId>().unwrap(),
        name: format!("d{n}").parse().unwrap(),
        person: None,
        note: None,
        access: Access::Everything,
        dns: DeviceDns::Auto,
        exit,
        ends: None,
        address4: Some(format!("10.86.12.{n}").parse().unwrap()),
        address6: Some(format!("fd4c:91e2:77a0::{n}").parse().unwrap()),
        site_lan: Vec::new(),
        endpoint: None,
        keepalive: 0,
        old_address: None,
        admission: Admission::Active(DeviceKey {
            public: PublicKey::new([n; 32]).unwrap(),
            shared: None,
        }),
    }
}

fn network(name: &str, address4: &str, address6: &str, port: u16, devices: Vec<Device>) -> Network {
    Network {
        name: name.parse().unwrap(),
        title: None,
        key: SecretKey::new([7; 32]),
        port,
        address4: net(address4),
        address6: Some(net(address6)),
        mtu: None,
        engine: EngineKind::Wireguard,
        lan: LanMode::Nat,
        stopped: false,
        adopted: StartedBy::Nothing,
        routes: true,
        devices,
    }
}

fn file_exit() -> Exit {
    Exit::File {
        number: ExitNumber::new(7101).unwrap(),
        name: "provider".parse().unwrap(),
        when_down: WhenDown::Block,
        file: ProviderFile {
            key: SecretKey::new([9; 32]),
            addresses: vec![net("10.64.99.2/32"), net("fc00:bbbb::2/128")],
            dns: Some("10.64.0.1".parse().unwrap()),
            mtu: None,
            peers: Vec::new(),
            left_out: Vec::new(),
        },
    }
}

fn forestvpn() -> Exit {
    Exit::ForestVpn {
        location: "smart".parse().unwrap(),
        when_down: WhenDown::Block,
    }
}

// The worked example: Rosa phone Direct, Blue laptop through a file, Attic TV through ForestVPN.
fn example() -> State {
    let via = |id: ExitId| ExitRef::Via(id);
    let mut state = State::default();
    state.server.ipv6 = true;
    state.server.dns = ServerDns::Address("9.9.9.9".parse().unwrap());
    state.exits = vec![file_exit(), forestvpn()];
    state.networks = vec![network(
        "wg0",
        "10.86.12.1/24",
        "fd4c:91e2:77a0::1/64",
        51820,
        vec![
            device(2, ExitRef::Direct),
            device(3, via(ExitId::File(ExitNumber::new(7101).unwrap()))),
            device(4, via(ExitId::ForestVpn)),
        ],
    )];
    state
}

fn route(dest: &str, device: &str, gateway: Option<&str>) -> RouteFact {
    RouteFact {
        dest: net(dest),
        device: device.to_owned(),
        gateway: gateway.map(|g| g.parse().unwrap()),
        table: 254,
        protocol: 2,
        metric: 0,
    }
}

fn link(name: &str, addresses: &[&str], bridge: bool) -> LinkFact {
    LinkFact {
        name: name.to_owned(),
        up: true,
        addresses: addresses.iter().map(|a| net(a)).collect(),
        mtu: 1500,
        bridge,
    }
}

// A server at home: eth0 192.168.1.2/24.
fn home() -> Facts {
    Facts {
        links: vec![
            link("lo", &["127.0.0.1/8"], false),
            link("eth0", &["192.168.1.2/24"], false),
        ],
        routes: vec![
            route("0.0.0.0/0", "eth0", Some("192.168.1.1")),
            route("192.168.1.0/24", "eth0", None),
        ],
        web_user: Some(990),
        ..Facts::default()
    }
}

fn with_fvpn0(mut facts: Facts) -> Facts {
    facts.links.push(link(
        "fvpn0",
        &[
            "100.80.0.9/32",
            "100.64.9.7/32",
            "fe80::1/64",
            "fd32:8e7a:a6e0::9/128",
            "fd6f:58bc:68f8::7/128",
        ],
        false,
    ));
    facts.routes.push(route("100.80.0.0/12", "fvpn0", None));
    facts
}

#[test]
fn the_worked_example_is_the_proven_text_byte_for_byte() {
    assert_eq!(plan(&example(), &home()).nft, include_str!("golden.nft"));
    // A ForestVPN interface with two addresses adds its own while the switch is off, no more.
    let own = include_str!("golden.nft")
        .replace(
            "ct reply ip daddr 10.64.99.2",
            "ct reply ip daddr { 10.64.99.2, 100.64.9.7, 100.80.0.9 }",
        )
        .replace(
            "ct reply ip6 daddr fc00:bbbb::2",
            "ct reply ip6 daddr { fc00:bbbb::2, fd32:8e7a:a6e0::9, fd6f:58bc:68f8::7 }",
        );
    assert_eq!(plan(&example(), &with_fvpn0(home())).nft, own);
}

#[test]
fn with_the_apps_switch_on_the_text_is_the_second_golden_one() {
    let mut state = example();
    state.server.forestvpn_apps = true;
    assert_eq!(
        plan(&state, &with_fvpn0(home())).nft,
        include_str!("golden_apps.nft")
    );
}

#[test]
fn the_apps_without_ipv6_reject_it_and_without_the_exit_nothing_is_snatted() {
    let mut state = example();
    state.server.forestvpn_apps = true;
    state.server.ipv6 = false;
    let text = plan(&state, &with_fvpn0(home())).nft;
    assert!(text.contains("ip6 saddr fd32:8e7a:a6e0::/48 counter reject"));
    assert!(!text.contains("snat ip6"));
    assert!(text.contains("snat ip to 100.64.9.7"));

    state.exits.pop();
    let plan = plan(&state, &with_fvpn0(home()));
    assert!(!plan.nft.contains("snat"));
    assert!(plan
        .nft
        .contains(r#"set exits { type ifname; elements = { "wgx7101", "fvpn0" }; }"#));
    assert!(plan
        .nft
        .contains(r#"oifname { "wg0", "wgx7101", "fvpn0" } tcp flags"#));
}

fn words(rule: &Rule) -> String {
    let mut out = format!(
        "{} {}",
        if rule.family == Family::V4 { 4 } else { 6 },
        rule.pref
    );
    for (key, value) in [("iif", &rule.iif), ("oif", &rule.oif)] {
        if let Some(value) = value {
            out += &format!(" {key} {value}");
        }
    }
    if let Some(from) = rule.from {
        out += &format!(" from {from}");
    }
    if let Some(to) = rule.to {
        out += &format!(" to {to}");
    }
    out += &format!(" lookup {}", rule.table);
    if let Some(n) = rule.suppress_prefix {
        out += &format!(" suppress {n}");
    }
    out
}

#[test]
fn the_rules_are_those_of_the_worked_example() {
    let got: Vec<String> = plan(&example(), &home()).rules.iter().map(words).collect();
    assert_eq!(
        got,
        [
            "4 6999 iif wg0 from 10.86.12.3/32 to 10.64.0.1 lookup 7101",
            "4 6999 iif wg0 from 10.86.12.4/32 to 100.64.0.53 lookup 7100",
            "4 7000 iif wg0 lookup 254 suppress 0",
            "6 7000 iif wg0 lookup 254 suppress 0",
            "4 7001 iif wg0 from 10.86.12.3/32 lookup 7101",
            "6 7001 iif wg0 from fd4c:91e2:77a0::3/128 lookup 7101",
            "4 7001 iif wg0 from 10.86.12.4/32 lookup 7100",
            "6 7001 iif wg0 from fd4c:91e2:77a0::4/128 lookup 7100",
            "4 7000 iif wgx7101 lookup 254 suppress 0",
            "4 7002 iif wgx7101 lookup 0",
            "6 7000 iif wgx7101 lookup 254 suppress 0",
            "6 7002 iif wgx7101 lookup 0",
            "4 7000 iif fvpn0 lookup 254 suppress 0",
            "4 7002 iif fvpn0 lookup 0",
            "6 7000 iif fvpn0 lookup 254 suppress 0",
            "6 7002 iif fvpn0 lookup 0",
            "4 7002 oif wgx7101 lookup 7101",
            "6 7002 oif wgx7101 lookup 7101",
            "4 7002 iif lo from 10.64.99.2/32 lookup 7101",
            "6 7002 iif lo from fc00:bbbb::2/128 lookup 7101",
            "4 7002 oif fvpn0 lookup 7100",
            "6 7002 oif fvpn0 lookup 7100",
        ]
    );
}

fn line(route: &PlanRoute) -> String {
    let target = match &route.target {
        Target::Device(d) => d.clone(),
        Target::Unreachable => "unreachable".to_owned(),
    };
    let mut out = format!("{} {} {target}", route.table, route.dest);
    if let Some(metric) = route.metric {
        out += &format!(" metric {metric}");
    }
    if let Some(src) = route.src {
        out += &format!(" src {src}");
    }
    out
}

#[test]
fn each_exit_table_has_its_default_and_the_lock_behind_it() {
    let got: Vec<String> = plan(&example(), &with_fvpn0(home()))
        .routes
        .iter()
        .map(line)
        .collect();
    assert_eq!(
        got,
        [
            "7101 0.0.0.0/0 wgx7101",
            "7101 0.0.0.0/0 unreachable metric 4294967295",
            "7101 ::/0 wgx7101",
            "7101 ::/0 unreachable metric 4294967295",
            "7100 0.0.0.0/0 fvpn0",
            "7100 0.0.0.0/0 unreachable metric 4294967295",
            "7100 ::/0 fvpn0",
            "7100 ::/0 unreachable metric 4294967295",
        ]
    );
    // With the apps on, the server's own probes leave with the exit's address.
    let mut state = example();
    state.server.forestvpn_apps = true;
    let got: Vec<String> = plan(&state, &with_fvpn0(home()))
        .routes
        .iter()
        .map(line)
        .collect();
    assert!(
        got.contains(&"7100 0.0.0.0/0 fvpn0 src 100.64.9.7".to_owned()),
        "{got:?}"
    );
    assert!(
        got.contains(&"7100 ::/0 fvpn0 src fd6f:58bc:68f8::7".to_owned()),
        "{got:?}"
    );
}

#[test]
fn an_exit_without_ipv6_gets_only_the_lock_for_it() {
    let mut state = example();
    if let Some(Exit::File { file, .. }) = state.exits.first_mut() {
        file.addresses.pop();
    }
    let got: Vec<String> = plan(&state, &home()).routes.iter().map(line).collect();
    assert!(!got.contains(&"7101 ::/0 wgx7101".to_owned()));
    assert!(got.contains(&"7101 ::/0 unreachable metric 4294967295".to_owned()));
}

#[test]
fn a_device_that_may_not_connect_is_in_no_set_and_has_no_rule() {
    let mut state = example();
    let devices = &mut state.networks[0].devices;
    let key = DeviceKey {
        public: PublicKey::new([3; 32]).unwrap(),
        shared: None,
    };
    devices[1].admission = Admission::Paused { key, since: 1 };
    // And one whose exit is gone: it is blocked, never sent out directly.
    devices[2].exit = ExitRef::Via(ExitId::File(ExitNumber::new(7999).unwrap()));
    let plan = plan(&state, &home());
    for set in ["set direct4", "set pass4", "set direct6", "set pass6"] {
        let line = plan.nft.lines().find(|l| l.contains(set)).unwrap();
        let part = &line[line.find(set).unwrap()..];
        let part = &part[..part.find('}').unwrap()];
        for address in ["12.3", "12.4", "::3", "::4"] {
            assert!(!part.contains(address), "{address}: {line}");
        }
    }
    for address in ["10.86.12.3", "10.86.12.4", "fd4c:91e2:77a0::3"] {
        assert!(!plan.rules.iter().any(|r| words(r).contains(address)));
    }
}

#[test]
fn a_site_follows_its_exit_with_the_lan_behind_it() {
    let mut state = example();
    state.networks[0].devices[1].site_lan = vec![net("192.168.50.0/24")];
    let mut facts = home();
    facts.routes.push(route("192.168.50.0/24", "wg0", None));
    let plan = plan(&state, &facts);
    let has = |needle: &str| assert!(plan.nft.contains(needle), "{needle}\n{}", plan.nft);
    has("set lan4 { type ipv4_addr; flags interval; elements = { 10.86.12.0/24, 192.168.1.0/24, 192.168.50.0/24 }; }");
    has("set inside4 { type ipv4_addr; flags interval; elements = { 10.86.12.0/24, 192.168.50.0/24 }; }");
    has(r#"192.168.50.0/24 . "wgx7101""#);
    has("192.168.50.0/24 . 10.64.0.1");
    has("192.168.50.0/24 : 10.64.0.1");
    assert!(plan
        .rules
        .iter()
        .any(|r| words(r) == "4 7001 iif wg0 from 192.168.50.0/24 lookup 7101"));
}

#[test]
fn a_range_that_would_open_the_guard_stands_in_no_set() {
    let mut state = example();
    // An adopted file may say this of a device; it must not put everybody on Direct.
    state.networks[0].devices[0].site_lan = vec![net("0.0.0.0/0"), net("::/0"), net("10.0.0.0/8")];
    let text = plan(&state, &home()).nft;
    assert!(!text.contains("0.0.0.0/0"), "{text}");
    assert!(!text.contains("::/0"), "{text}");
    for set in ["direct4", "pass4", "inside4"] {
        let has = elements_of(&text, set);
        assert!(!has.contains(&"10.0.0.0/8".to_owned()), "{set}: {has:?}");
    }
}

#[test]
fn the_lan_sets_hold_private_ranges_only_and_none_inside_another() {
    let mut facts = home();
    facts.routes.extend([
        route("203.0.113.0/24", "eth0", None),
        route("10.0.0.0/8", "eth0", Some("192.168.1.1")),
        route("10.86.12.0/24", "wg0", None),
        route("100.90.0.0/16", "eth0", None),
        route("172.20.0.0/16", "docker0", None),
        route("fc00:1::/64", "eth0", None),
        route("fe80::/64", "eth0", None),
        route("2001:db8::/64", "eth0", None),
    ]);
    let text = plan(&example(), &facts).nft;
    assert!(text.contains("set lan4 { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 100.90.0.0/16, 172.20.0.0/16, 192.168.1.0/24 }; };"), "{text}");
    assert!(text.contains("set lan6 { type ipv6_addr; flags interval; elements = { fc00:1::/64, fd4c:91e2:77a0::/64 }; }"), "{text}");
}

#[test]
fn the_dns_map_asks_the_devices_own_choice_then_the_exit_then_the_server() {
    let mut state = example();
    state.networks[0].devices[0].dns = DeviceDns::Server;
    state.networks[0].devices[1].dns = DeviceDns::Address("192.168.1.53".parse().unwrap());
    let text = plan(&state, &home()).nft;
    assert!(text.contains("map dns4 { type ipv4_addr : ipv4_addr; flags interval; elements = { 10.86.12.3 : 192.168.1.53, 10.86.12.4 : 100.64.0.53 }; }"), "{text}");
    // The exit's resolver stays reachable only through the exit, whatever the device asks.
    assert!(text.contains("10.86.12.3 . 10.64.0.1"));
    state.server.dns = ServerDns::Server;
    state.networks[0].devices[0].dns = DeviceDns::Auto;
    assert!(!plan(&state, &home()).nft.contains("10.86.12.2 :"));
}

#[test]
fn two_networks_are_a_set_and_each_has_its_port_and_page_lines() {
    let mut state = example();
    let mut second = network("wg1", "10.90.0.1/24", "fd00:90::1/64", 51821, Vec::new());
    second.lan = LanMode::Routed;
    state.networks.push(second);
    let text = plan(&state, &home()).nft;
    let has = |needle: &str| assert!(text.contains(needle), "{needle}\n{text}");
    has(r#"iifname { "wg0", "wg1" } ip daddr 169.254.0.0/16"#);
    has(r#"iifname { "wg0", "wg1" } ip daddr != @lan4"#);
    has(r#"oifname != { "wg0", "wg1" } counter masquerade"#);
    has("udp dport 51820 counter");
    has("udp dport 51821 counter");
    has(r#"iifname != { "lo", "wg0", "wg1" } ip daddr 10.90.0.1 tcp dport 443 counter drop"#);
    has(r#"iifname { "wg0", "wg1" } ip daddr { 10.86.12.1, 10.90.0.1 } meta l4proto"#);
    // The routed network's LAN sees its own addresses.
    let accept = text.find("oifname != @exits ip saddr 10.90.0.0/24 ip daddr @lan4 counter accept");
    assert!(
        accept.is_some() && accept < text.find("masquerade"),
        "{text}"
    );
    assert!(!text.contains("ip saddr 10.86.12.0/24 ip daddr @lan4"));
}

#[test]
fn a_stopped_network_is_guarded_but_gets_nothing_else() {
    let mut state = example();
    state.networks[0].stopped = true;
    let plan = plan(&state, &home());
    assert!(plan.nft.contains(r#"iifname "wg0" ip daddr != @lan4"#));
    assert!(!plan.nft.contains("10.86.12.2"));
    assert!(!plan.nft.contains("dport 51820"));
    assert!(!plan.links.iter().any(|l| l.name == "wg0"));
    let wg0 = Some("wg0".to_owned());
    assert!(!plan.rules.iter().any(|r| r.iif == wg0));
}

#[test]
fn links_carry_addresses_mtu_and_whether_a_range_route_comes_with_them() {
    let links = plan(&example(), &home()).links;
    assert_eq!(links.len(), 2, "fv makes fvpn0 itself");
    assert_eq!(links[0].name, "wg0");
    assert_eq!(
        links[0].addresses,
        [net("10.86.12.1/24"), net("fd4c:91e2:77a0::1/64")]
    );
    assert_eq!((links[0].mtu, links[0].range_route), (1416, true));
    assert_eq!(links[1].name, "wgx7101");
    assert_eq!((links[1].addresses.len(), links[1].range_route), (2, false));
}

#[test]
fn ipv6_off_leaves_nothing_of_ours_with_ipv6() {
    let mut state = example();
    state.server.ipv6 = false;
    let plan = plan(&state, &home());
    assert!(plan.rules.iter().all(|r| r.family == Family::V4));
    assert!(plan.routes.iter().all(|r| r.dest.addr().is_ipv4()));
    assert!(plan
        .links
        .iter()
        .flat_map(|l| &l.addresses)
        .all(|a| a.addr().is_ipv4()));
    assert!(!plan.nft.contains("fd4c:"));
    // The guard still stands for the other family.
    assert!(plan.nft.contains(r#"iifname "wg0" ip6 daddr != @lan6"#));
    assert!(!plan.sysctls.iter().any(|(n, _)| n.contains("ipv6")));
}

#[test]
fn accept_ra_is_raised_before_forwarding_where_it_was_one() {
    let mut facts = home();
    for (name, value) in [("default", "1"), ("eth0", "1"), ("eth1", "0"), ("wg0", "1")] {
        facts
            .sysctls
            .insert(format!("net/ipv6/conf/{name}/accept_ra"), value.to_owned());
    }
    let got: Vec<String> = plan(&example(), &facts)
        .sysctls
        .iter()
        .map(|(n, v)| format!("{n}={v}"))
        .collect();
    assert_eq!(
        got,
        [
            "net/ipv6/conf/default/accept_ra=2",
            "net/ipv6/conf/eth0/accept_ra=2",
            "net/ipv4/ip_forward=1",
            "net/ipv6/conf/all/forwarding=1",
            "net/ipv4/conf/wgx7101/rp_filter=2",
            "net/ipv4/conf/fvpn0/rp_filter=2",
        ]
    );
}

#[test]
fn on_a_router_nat_forwarding_and_other_firewalls_are_fw4s() {
    let mut facts = home();
    facts.openwrt = true;
    facts.firewalls = vec![FirewallFound::Docker { ipv6: false }];
    let mut state = example();
    state.server.other_firewalls = OtherFirewalls::Manage;
    let plan = plan(&state, &facts);
    assert!(!plan.nft.contains("chain nat") && plan.nft.contains("chain guard"));
    assert!(plan.sysctls.iter().all(|(n, _)| n.ends_with("rp_filter")));
    assert!(plan.neighbours.is_empty());
}

#[test]
fn a_server_without_a_network_still_has_a_text_that_loads() {
    let text = plan(&State::default(), &Facts::default()).nft;
    assert!(
        text.contains("chain guard") && !text.contains("iifname \""),
        "{text}"
    );
    assert!(!text.contains("{ }"), "{text}");
}

fn adds(state: &State, facts: &Facts) -> Vec<String> {
    plan(state, facts)
        .neighbours
        .iter()
        .map(|n| format!("{:?} {}", n.tool, n.add.join(" ")))
        .collect()
}

#[test]
fn docker_gets_an_accept_for_each_way_out_and_never_for_an_unpublished_bridge() {
    let mut state = example();
    state.exits.pop();
    state.networks[0].devices.pop();
    let mut facts = home();
    facts.links.push(link("docker0", &["172.17.0.1/16"], true));
    facts.links.push(link("eth1", &["192.168.2.2/24"], false));
    facts.links.push(link("veth12", &["fe80::2/64"], false));
    facts.firewalls = vec![FirewallFound::Docker { ipv6: false }];
    // Nothing without the consent.
    assert!(adds(&state, &facts).is_empty());
    state.server.other_firewalls = OtherFirewalls::Manage;
    let tail = "-m comment --comment wgrest -j ACCEPT";
    let mut expected: Vec<String> = ["eth0", "eth1", "wgx7101", "wg0"]
        .iter()
        .map(|o| format!("Iptables -I DOCKER-USER -i wg0 -o {o} {tail}"))
        .collect();
    expected.push(format!(
        "Iptables -I DOCKER-USER -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED {tail}"
    ));
    assert_eq!(adds(&state, &facts), expected);
    facts.firewalls = vec![FirewallFound::Docker { ipv6: true }];
    assert_eq!(adds(&state, &facts).len(), 10);
}

#[test]
fn ufw_and_firewalld_get_their_own_words() {
    let mut state = example();
    state.server.other_firewalls = OtherFirewalls::Manage;
    state.server.dns = ServerDns::Server;
    state.server.forestvpn_apps = true;
    let mut facts = with_fvpn0(home());
    facts.firewalls = vec![FirewallFound::Ufw];
    assert_eq!(
        adds(&state, &facts),
        [
            "Ufw route allow in on wg0 comment wgrest",
            "Ufw allow 51820/udp comment wgrest",
            "Ufw allow 443/tcp comment wgrest",
            "Ufw allow in on wg0 to any port 53 comment wgrest",
            "Ufw route allow in on fvpn0 out on eth0 comment wgrest",
        ]
    );
    state.server.reachable = Reachable::Vpn;
    assert!(adds(&state, &facts)
        .contains(&"Ufw allow in on wg0 to any port 443 proto tcp comment wgrest".to_owned()));
    // In a container ufw and firewalld belong to the host.
    facts.container = true;
    assert!(adds(&state, &facts).is_empty());
    facts.container = false;
    facts.firewalls = vec![FirewallFound::Firewalld {
        zone: "public".to_owned(),
    }];
    let got = adds(&state, &facts);
    for needle in [
        "FirewallCmd --zone=public --add-interface=wg0",
        "FirewallCmd --zone=public --add-interface=wgx7101",
        "FirewallCmd --zone=public --add-interface=fvpn0",
        "FirewallCmd --zone=public --add-forward",
        "FirewallCmd --zone=public --add-port=51820/udp",
        r#"FirewallCmd --zone=public --add-rich-rule=rule family="ipv4" source address="10.86.12.0/24" port port="443" protocol="tcp" accept"#,
    ] {
        assert!(got.contains(&needle.to_owned()), "{needle}\n{got:#?}");
    }
}

#[test]
fn docker_lets_app_devices_out_by_the_uplink_and_their_answers_back() {
    let mut state = example();
    state.server.other_firewalls = OtherFirewalls::Manage;
    state.server.forestvpn_apps = true;
    let mut facts = with_fvpn0(home());
    facts.firewalls = vec![FirewallFound::Docker { ipv6: false }];
    let got = adds(&state, &facts);
    let tail = "-m comment --comment wgrest -j ACCEPT";
    for needle in [
        format!("Iptables -I DOCKER-USER -i fvpn0 -o eth0 -s 100.80.0.0/12 {tail}"),
        format!("Iptables -I DOCKER-USER -i eth0 -o fvpn0 -d 100.80.0.0/12 -m conntrack --ctstate RELATED,ESTABLISHED {tail}"),
    ] {
        assert!(got.contains(&needle), "{needle}\n{got:#?}");
    }
}

#[test]
fn an_exit_without_a_resolver_of_its_own_is_asked_at_a_public_one_and_only_through_it() {
    let mut state = example();
    if let Some(Exit::File { file, .. }) = state.exits.first_mut() {
        file.dns = None;
    }
    let address = |a: &str| ServerDns::Address(a.parse().unwrap());
    for (server, asked) in [
        (address("8.8.4.4"), "8.8.4.4"),
        // The LAN's resolver would answer by the server's own line.
        (address("192.168.1.53"), "9.9.9.9"),
        (address("100.64.1.1"), "9.9.9.9"),
        (ServerDns::Server, "9.9.9.9"),
    ] {
        state.server.dns = server;
        let plan = plan(&state, &home());
        for needle in [
            format!("10.86.12.3 : {asked}"),
            format!("10.86.12.3 . {asked}"),
        ] {
            assert!(plan.nft.contains(&needle), "{needle}\n{}", plan.nft);
        }
        let rule = format!("4 6999 iif wg0 from 10.86.12.3/32 to {asked} lookup 7101");
        assert!(plan.rules.iter().any(|r| words(r) == rule), "{rule}");
    }
}

// An adopted file may give a device a second address, in the network's range or outside it.
#[test]
fn every_single_address_of_a_device_is_let_out_and_masqueraded() {
    let mut state = example();
    state.networks[0].devices[1].site_lan = vec![net("10.86.12.77/32"), net("10.9.9.9/32")];
    let plan = plan(&state, &home());
    let has = |needle: &str| assert!(plan.nft.contains(needle), "{needle}\n{}", plan.nft);
    has("10.9.9.9, 10.86.12.2");
    has(r#"10.86.12.77 . "wgx7101", 10.9.9.9 . "wgx7101""#);
    has("set inside4 { type ipv4_addr; flags interval; elements = { 10.9.9.9, 10.86.12.0/24 }; }");
    for address in ["10.86.12.77", "10.9.9.9"] {
        let rule = format!("4 7001 iif wg0 from {address}/32 lookup 7101");
        assert!(plan.rules.iter().any(|r| words(r) == rule), "{rule}");
    }
}

#[test]
fn a_routed_network_is_still_masqueraded_into_an_exit() {
    let mut state = example();
    state.networks[0].lan = LanMode::Routed;
    let text = plan(&state, &home()).nft;
    // The exit's resolver may lie in a wide private route, and so in `lan4`.
    let accept = "oifname != @exits ip saddr 10.86.12.0/24 ip daddr @lan4 counter accept";
    assert!(text.contains(accept), "{text}");
}

// Without its route a packet for it would follow the default route, if the rules are gone too.
#[test]
fn the_lan_of_a_site_that_got_no_route_does_not_open_the_guard() {
    let mut state = example();
    state.networks[0].devices[1].site_lan = vec![net("192.168.50.0/24")];
    state.networks[0].routes = false;
    let text = plan(&state, &home()).nft;
    assert!(
        text.contains("elements = { 10.86.12.0/24, 192.168.1.0/24 }; }; set lan6"),
        "{text}"
    );
    assert!(text.contains(r#"192.168.50.0/24 . "wgx7101""#), "{text}");
}

#[test]
fn the_apps_alone_get_forwarding_and_their_way_past_docker() {
    let mut state = example();
    state.server.forestvpn_apps = true;
    state.server.other_firewalls = OtherFirewalls::Manage;
    let mut facts = with_fvpn0(home());
    facts.firewalls = vec![FirewallFound::Docker { ipv6: false }];
    state.networks[0].stopped = true;
    let got = adds(&state, &facts);
    assert!(
        got.iter().any(|a| a.contains("-i fvpn0 -o eth0")),
        "{got:?}"
    );
    state.networks.clear();
    assert_eq!(adds(&state, &facts).len(), 2);
    let forward = ("net/ipv4/ip_forward".to_owned(), "1".to_owned());
    assert!(plan(&state, &facts).sysctls.contains(&forward));
}

/// The elements of a set in the text.
fn elements_of(text: &str, set: &str) -> Vec<String> {
    let after = text.split(&format!("set {set} {{")).nth(1).unwrap();
    let own = after.split('}').next().unwrap();
    let list = own.split("elements = { ").nth(1);
    list.map_or(Vec::new(), |l| {
        l.trim().split(", ").map(str::to_owned).collect()
    })
}

proptest::proptest! {
    // Whatever the devices are: each range that may leave stands in one set, and one on an exit
    // has its rules; no other range stands anywhere, and no set names an address twice.
    #[test]
    fn a_range_is_direct_or_passes_with_its_rules_or_is_blocked(
        choices in proptest::collection::vec((0usize..4, 0u8..4, 0usize..6), 0..7),
    ) {
        let lans = ["0.0.0.0/0", "10.0.0.0/8", "192.168.50.0/24", "192.168.0.0/16", "10.86.12.200/32", "::/0"];
        let known = ExitId::File(ExitNumber::new(7101).unwrap());
        let gone = ExitId::File(ExitNumber::new(7999).unwrap());
        let exits = [ExitRef::Direct, ExitRef::Via(known), ExitRef::Via(ExitId::ForestVpn), ExitRef::Via(gone)];
        let mut state = example();
        state.networks[0].devices = choices.iter().zip(2u8..).map(|((exit, kind, lan), n)| {
            let mut device = device(n, exits[*exit]);
            if let (0, Admission::Active(key)) = (*kind, device.admission.clone()) {
                device.admission = Admission::Paused { key, since: 1 };
            }
            if *kind == 1 {
                device.site_lan = vec![net(lans[*lan])];
            }
            device
        }).collect();
        let plan = plan(&state, &home());
        let direct = elements_of(&plan.nft, "direct4");
        let known4 = elements_of(&plan.nft, "known4");
        let pass = elements_of(&plan.nft, "pass4");
        for ((exit, kind, _), n) in choices.iter().zip(2u8..) {
            let address = format!("10.86.12.{n}");
            let passes = pass.iter().filter(|p| p.starts_with(&format!("{address} . "))).count();
            let stands = (direct.iter().filter(|d| **d == address).count(), passes);
            let may = *kind != 0;
            proptest::prop_assert_eq!(stands, (usize::from(may && *exit == 0), usize::from(may && matches!(exit, 1 | 2))));
            proptest::prop_assert_eq!(known4.contains(&address), may, "{}", address);
        }
        let mut ranges: Vec<IpNet> = Vec::new();
        for entry in direct.iter().chain(&pass) {
            let (range, exit) = entry.split_once(" . ").unwrap_or((entry, ""));
            let range = if range.contains('/') { net(range) } else { net(&format!("{range}/32")) };
            proptest::prop_assert!(!ranges.iter().any(|r| r.overlaps(&range)), "{} twice", range);
            ranges.push(range);
            let table = match exit { "" => None, "\"fvpn0\"" => Some(7100), _ => Some(7101) };
            let rules: Vec<u32> = plan.rules.iter()
                .filter(|r| r.pref == 7001 && r.from == Some(range)).map(|r| r.table).collect();
            proptest::prop_assert_eq!(rules, table.into_iter().collect::<Vec<_>>());
        }
    }
}

/// What `disjoint` gave when it compared each range with all of those kept.
fn disjoint_by_all(mut all: Vec<IpNet>, v6: bool) -> Vec<String> {
    all.retain(|r| r.addr().is_ipv6() == v6);
    all.iter_mut().for_each(|range| *range = range.network());
    all.sort_unstable_by_key(|r| (r.addr(), r.prefix()));
    let mut kept: Vec<IpNet> = Vec::new();
    for range in all {
        if !kept.iter().any(|k| k.overlaps(&range)) {
            kept.push(range);
        }
    }
    let text = |r: IpNet| {
        let full = if r.addr().is_ipv4() { 32 } else { 128 };
        let all = r.to_string();
        let short = all.strip_suffix(&format!("/{full}")).map(str::to_owned);
        short.unwrap_or(all)
    };
    kept.into_iter().map(text).collect()
}

proptest::proptest! {
    // Few addresses and any length, so that ranges often hold each other.
    #[test]
    fn a_set_holds_the_same_ranges_as_by_comparing_all(
        ranges in proptest::collection::vec((0u8..4, 0u8..4, 0u8..=32, proptest::bool::ANY), 0..24),
        v6 in proptest::bool::ANY,
    ) {
        let all: Vec<IpNet> = ranges.iter().map(|&(a, b, prefix, six)| if six {
            net(&format!("fd{a}0::{b}/{}", u16::from(prefix) * 4))
        } else {
            net(&format!("{}.0.0.{}/{prefix}", a * 64, b * 64))
        }).collect();
        proptest::prop_assert_eq!(nft::disjoint(all.clone(), v6), disjoint_by_all(all, v6));
    }
}

use super::tools::{checksum, largest};
use super::*;

#[test]
fn the_ping_has_the_checksum_of_its_words() {
    // An echo request with identifier 1 and sequence 1, and the same with an odd byte.
    assert_eq!(checksum(&[8, 0, 0, 0, 0, 1, 0, 1]), 0xf7fd);
    assert_eq!(checksum(&[8, 0, 0, 0, 0, 1, 0, 1, 1]), 0xf6fd);
}

#[test]
fn the_largest_passing_size_is_found_by_halving() {
    for limit in [84, 85, 1280, 1380, 1415] {
        assert_eq!(largest(84, 1416, |size| size <= limit), limit);
    }
}

#[test]
fn a_range_used_twice_is_named_and_one_used_once_is_not() {
    let mut facts = Facts::default();
    let network = |name: &str, address: &str| Network {
        name: name.parse().unwrap(),
        title: None,
        key: wgrest_core::tunnel::SecretKey::new([1; 32]),
        port: 1,
        address4: address.parse().unwrap(),
        address6: None,
        mtu: None,
        engine: Default::default(),
        lan: Default::default(),
        stopped: false,
        adopted: Default::default(),
        routes: true,
        devices: Vec::new(),
    };
    let mut state = State {
        networks: vec![network("wg0", "10.86.12.1/24")],
        ..State::default()
    };
    let route = |dest: &str, device: &str| wgrest_core::wire::RouteFact {
        dest: dest.parse().unwrap(),
        device: device.to_owned(),
        gateway: None,
        table: 254,
        protocol: 2,
        metric: 0,
    };
    // Its own connected route and a default route are no clash.
    facts.routes = vec![route("10.86.12.0/24", "wg0"), route("0.0.0.0/0", "eth0")];
    let both = |name: &str| Some(("10.86.12.0/24".parse().unwrap(), name.to_owned()));
    assert_eq!(clash(&state, &facts), None);
    facts.routes.push(route("10.86.0.0/16", "eth0"));
    assert_eq!(clash(&state, &facts), both("wg0"));
    // The same behind a gateway is only a way to other places.
    facts.routes[2].gateway = "192.168.1.1".parse().ok();
    assert_eq!(clash(&state, &facts), None);
    facts.routes[2].dest = "10.86.12.128/25".parse().unwrap();
    assert_eq!(clash(&state, &facts), both("wg0"));
    facts.routes.pop();
    state.networks.push(network("wg1", "10.86.12.9/24"));
    assert_eq!(clash(&state, &facts), both("wg0"));
}

#[test]
fn without_a_network_nothing_of_ours_is_called_missing() {
    let mut steps = Vec::new();
    let state = State::default();
    let facts = Facts::default();
    let seen = Seen {
        module: true,
        clock_ok: true,
        arrived: Default::default(),
        handshake: Default::default(),
        way: |_, _, _| None,
        patience: Default::default(),
    };
    walk(&state, None, &facts, &seen, &mut |done| steps = done);
    for name in [
        CheckName::Engine,
        CheckName::Port,
        CheckName::Forwarding,
        CheckName::Nat,
    ] {
        let step = steps.iter().find(|s| s.step == name);
        assert!(
            matches!(step.map(|s| &s.result), Some(CheckResult::NotTested)),
            "{name:?}: {step:?}"
        );
    }
}

#[test]
fn without_a_packet_the_way_in_is_named() {
    let seen = |count| Seen {
        module: true,
        clock_ok: true,
        arrived: [("wg0".parse().unwrap(), count)].into(),
        handshake: BTreeMap::new(),
        way: |_, _, _| None,
        patience: Duration::ZERO,
    };
    let at = |address: &str| Facts {
        links: vec![wgrest_core::wire::LinkFact {
            name: "eth0".to_owned(),
            up: true,
            addresses: vec![address.parse().unwrap()],
            mtu: 1500,
            bridge: false,
        }],
        routes: vec![wgrest_core::wire::RouteFact {
            dest: "0.0.0.0/0".parse().unwrap(),
            device: "eth0".to_owned(),
            gateway: None,
            table: 254,
            protocol: 2,
            metric: 0,
        }],
        ..Facts::default()
    };
    let network = Network {
        name: "wg0".parse().unwrap(),
        title: None,
        key: wgrest_core::tunnel::SecretKey::new([1; 32]),
        port: 51820,
        address4: "10.86.12.1/24".parse().unwrap(),
        address6: None,
        mtu: None,
        engine: Default::default(),
        lan: Default::default(),
        stopped: false,
        adopted: Default::default(),
        routes: true,
        devices: Vec::new(),
    };
    let code = |address: &str, count| match port(&[&network], &at(address), &seen(count)) {
        CheckResult::Broken { code, values } => Some((code, values.contains_key("address"))),
        _ => None,
    };
    assert_eq!(code("192.168.1.2/24", 1), None);
    assert_eq!(
        code("100.70.0.2/24", 0),
        Some((Code::NoPublicAddress, false))
    );
    assert_eq!(code("192.168.1.2/24", 0), Some((Code::NoPackets, true)));
    assert_eq!(code("203.0.113.5/24", 0), Some((Code::NoPackets, false)));
    // A missing interface: the kernel without WireGuard, or an engine that stopped.
    let engine_code = |module| {
        let seen = Seen { module, ..seen(0) };
        match engine(&[&network], &Facts::default(), &seen) {
            CheckResult::Broken { code, .. } => Some(code),
            _ => None,
        }
    };
    assert_eq!(engine_code(true), Some(Code::EngineStopped));
    assert_eq!(engine_code(false), Some(Code::ModuleMissing));
}

#[test]
fn the_uplinks_address_is_the_one_beside_its_gateway() {
    let facts = Facts {
        links: vec![wgrest_core::wire::LinkFact {
            name: "eth0".to_owned(),
            up: true,
            addresses: ["203.0.113.2/24", "192.168.1.2/24"]
                .map(|a| a.parse().unwrap())
                .into(),
            mtu: 1500,
            bridge: false,
        }],
        routes: vec![wgrest_core::wire::RouteFact {
            dest: "0.0.0.0/0".parse().unwrap(),
            device: "eth0".to_owned(),
            gateway: "192.168.1.1".parse().ok(),
            table: 254,
            protocol: 2,
            metric: 0,
        }],
        ..Facts::default()
    };
    assert_eq!(uplink_address(&facts), "192.168.1.2".parse().ok());
}

#[test]
fn the_command_that_installs_the_module_is_named_for_the_system_that_is_known() {
    let debian = "ID=ubuntu\nID_LIKE=debian\n";
    assert_eq!(
        install_command(debian, false),
        Some("apt install wireguard")
    );
    let fedora = "NAME=x\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n";
    assert_eq!(
        install_command(fedora, false),
        Some("dnf install wireguard-tools")
    );
    let router = "ID=\"openwrt\"\n";
    assert_eq!(
        install_command(router, false),
        Some("opkg install kmod-wireguard")
    );
    assert_eq!(
        install_command(router, true),
        Some("apk add kmod-wireguard")
    );
    assert_eq!(install_command("ID=plan9\n", false), None);
}

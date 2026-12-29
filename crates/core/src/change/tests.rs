use std::time::Duration;

use super::*;
use crate::conf;
use crate::conf::tests::{bundle, key, settings, wg0};
use crate::model::*;
use crate::tunnel::{IpNet, Now, PublicKey};
use crate::wire::{ClientKind, Ctx, EditKind, ForestVpnCtx, LinkFact, RouteFact, WayIn, KEY_GAP};

mod admins;
mod ranges;
mod refusals;
mod risk;
mod writes;

const NOW: u64 = 1_800_000_000;

pub(crate) fn ctx() -> Ctx {
    Ctx {
        now: Now {
            wall: NOW,
            boot: Duration::ZERO,
        },
        clock_ok: true,
        host: Default::default(),
        random: std::array::from_fn(|i| i as u8 * 3 + 1),
        facts: Default::default(),
        way_in: WayIn::Local,
        forestvpn: ForestVpnCtx::default(),
        secret: Hash([7; 32]),
        files: Vec::new(),
        ports: Vec::new(),
    }
}

pub(crate) fn edit_of(id: &DeviceId, edit: DeviceEdit) -> Change {
    Change::EditDevice {
        id: id.clone(),
        etag: Etag::Any,
        edit,
    }
}

fn new_device(name: &str, key: KeyOrLink) -> NewDevice {
    NewDevice {
        name: name.parse().unwrap(),
        network: None,
        person: None,
        note: None,
        access: Default::default(),
        dns: Default::default(),
        exit: None,
        ends: None,
        site_lan: Vec::new(),
        key,
    }
}

fn public(n: u8) -> PublicKey {
    key(n).try_into().unwrap()
}

fn add(name: &str, n: u8) -> Change {
    Change::AddDevice(new_device(name, KeyOrLink::Key(public(n))))
}

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

fn start() -> (Bundle, State) {
    let raw = bundle(&[("wireguard/wg0.conf", &wg0()), ("wgrest.conf", &settings())]);
    let state = conf::state(&raw).0;
    (raw, state)
}

/// Decides, writes, and reads back what was written.
fn apply_with(raw: &Bundle, state: &State, what: &Change, ctx: &Ctx) -> (Bundle, State) {
    let new = change(state, what, ctx).unwrap();
    let out = write(raw, state, &new, what).unwrap();
    let (read, broken) = conf::state(&out);
    assert_eq!(broken, [], "{what:?}");
    assert_eq!(read, new, "the files say what was decided: {what:?}");
    (out, read)
}

fn apply(raw: &Bundle, state: &State, what: &Change) -> (Bundle, State) {
    apply_with(raw, state, what, &ctx())
}

fn text(b: &Bundle) -> String {
    b.files[&"wireguard/wg0.conf".parse().unwrap()]
        .expose()
        .to_owned()
}

/// A state with two devices, "phone" (.2) and "laptop" (.3).
fn two() -> (Bundle, State) {
    let (raw, state) = start();
    let (raw, state) = apply(&raw, &state, &add("phone", 3));
    apply(&raw, &state, &add("laptop", 4))
}

fn id(state: &State, at: usize) -> DeviceId {
    state.networks[0].devices[at].id.clone()
}

#[test]
fn a_device_gets_the_next_free_address_and_no_other_line_changes() {
    let (raw, state) = start();
    let (raw, state) = apply(&raw, &state, &add("phone", 3));
    let (raw2, state) = apply(&raw, &state, &add("laptop", 4));
    let devices = &state.networks[0].devices;
    assert_eq!(devices[0].address4, Some("10.86.12.2".parse().unwrap()));
    assert_eq!(devices[1].address4, Some("10.86.12.3".parse().unwrap()));
    assert_eq!(
        devices[1].address6,
        Some("fd4c:91e2:77a0::3".parse().unwrap())
    );
    assert!(text(&raw).starts_with(&wg0()));
    assert!(text(&raw2).starts_with(&text(&raw)));
    // A gap is filled first.
    let (raw3, state) = apply(&raw2, &state, &Change::Remove(Who::Device(id(&state, 0))));
    let (_, state) = apply(&raw3, &state, &add("tablet", 5));
    assert_eq!(
        state.networks[0].devices[1].address4,
        Some("10.86.12.2".parse().unwrap())
    );
}

#[test]
fn removing_the_last_block_gives_the_old_bytes() {
    let (raw, state) = start();
    let (with, state) = apply(&raw, &state, &add("phone", 3));
    let (without, _) = apply(&with, &state, &Change::Remove(Who::Device(id(&state, 0))));
    assert_eq!(text(&without), wg0());
}

#[test]
fn a_file_without_a_last_newline_and_with_crlf_keeps_its_shape() {
    let wg = wg0().replace('\n', "\r\n");
    let raw = bundle(&[
        ("wireguard/wg0.conf", wg.trim_end()),
        ("wgrest.conf", &settings()),
    ]);
    let state = conf::state(&raw).0;
    let (raw, state) = apply(&raw, &state, &add("phone", 3));
    let (raw, _) = apply(&raw, &state, &Change::Pause(Who::Device(id(&state, 0))));
    let out = text(&raw);
    assert!(out.starts_with(wg.trim_end()));
    assert_eq!(out.matches('\n').count(), out.matches("\r\n").count());
}

#[test]
fn risk_per_change_and_way_in() {
    let (raw, state) = two();
    let phone = id(&state, 0);
    let wg0_name: IfName = "wg0".parse().unwrap();
    let (raw, state) = apply(&raw, &state, &Change::AddNetwork(Default::default()));
    let _ = raw;
    let other: IfName = state.networks[1].name.clone();

    let ways = [
        WayIn::Local,
        WayIn::Network(wg0_name.clone(), phone.clone()),
        WayIn::Network(other.clone(), "zzzzzzzz".parse().unwrap()),
        WayIn::Address("203.0.113.9".parse().unwrap()),
    ];
    let network = |edit: NetworkEdit| Change::EditNetwork {
        name: wg0_name.clone(),
        etag: Etag::Any,
        edit,
    };
    let settings = |edit: SettingsEdit| Change::EditSettings {
        etag: Etag::Any,
        edit,
    };
    let device = |edit: DeviceEdit| edit_of(&phone, edit);
    let engine = ForestVpnCtx {
        apps_possible: true,
        engine: true,
        linked: true,
        ..Default::default()
    };
    // [shell or loopback, its own device, another network's device, from outside]
    let table: Vec<(Change, [bool; 4])> = vec![
        (add("new", 9), [false; 4]),
        (
            network(NetworkEdit {
                port: Some(5000),
                ..Default::default()
            }),
            [true, true, false, false],
        ),
        (
            network(NetworkEdit {
                range: Some(net("10.99.0.0/24")),
                ..Default::default()
            }),
            [true, true, false, false],
        ),
        (
            network(NetworkEdit {
                engine: Some(EngineKind::Fvpnq),
                ..Default::default()
            }),
            [true, true, false, false],
        ),
        (
            network(NetworkEdit {
                title: Some(Some("Home".parse().unwrap())),
                ..Default::default()
            }),
            [false; 4],
        ),
        (Change::Stop(wg0_name.clone()), [true, true, false, false]),
        (
            Change::RemoveNetwork(wg0_name.clone()),
            [true, true, false, false],
        ),
        (
            Change::Pause(Who::Device(phone.clone())),
            [true, true, false, false],
        ),
        (
            Change::Remove(Who::Device(phone.clone())),
            [true, true, false, false],
        ),
        (
            Change::Replace {
                id: phone.clone(),
                key: KeyOrLink::Key(public(8)),
            },
            [true, true, false, false],
        ),
        (
            device(DeviceEdit {
                address: Some("10.86.12.99".parse().unwrap()),
                ..Default::default()
            }),
            [true, true, false, false],
        ),
        (
            device(DeviceEdit {
                name: Some("x".parse().unwrap()),
                ..Default::default()
            }),
            [false; 4],
        ),
        (
            device(DeviceEdit {
                exit: Some(ExitRef::Via(ExitId::ForestVpn)),
                ..Default::default()
            }),
            [false; 4],
        ),
        // A LAN route that covers where the person is.
        (
            device(DeviceEdit {
                site_lan: Some(vec![net("203.0.113.0/24")]),
                ..Default::default()
            }),
            [true, false, false, true],
        ),
        (
            settings(SettingsEdit {
                listen: Some("[::]:9999".parse().unwrap()),
                ..Default::default()
            }),
            [true; 4],
        ),
        (
            settings(SettingsEdit {
                reachable: Some(Reachable::Vpn),
                ..Default::default()
            }),
            [true, true, true, true],
        ),
        (
            settings(SettingsEdit {
                certificate: Some(Certificate::Own),
                ..Default::default()
            }),
            [true; 4],
        ),
        (
            settings(SettingsEdit {
                ipv6: Some(false),
                ..Default::default()
            }),
            [false; 4],
        ),
        (
            Change::ForestVpnApps {
                on: true,
                spend_connection: false,
            },
            [false; 4],
        ),
    ];
    let mut with = ctx();
    with.forestvpn = engine;
    let mut state = state;
    state.exits.push(Exit::ForestVpn {
        location: "smart".parse().unwrap(),
        when_down: WhenDown::Block,
    });
    for (what, expected) in table {
        // From outside only the shell may ask for "Only through the VPN".
        let new = change(&state, &what, &with).unwrap();
        let got: Vec<bool> = ways.iter().map(|w| risk(&state, &new, w)).collect();
        assert_eq!(got, expected, "{what:?}");
    }
}

#[test]
fn which_ranges_get_a_route() {
    let mut facts = Facts::default();
    facts.links.push(LinkFact {
        name: "eth0".into(),
        up: true,
        addresses: vec![net("192.168.1.2/24"), net("2001:db8::2/64")],
        mtu: 1500,
        bridge: false,
    });
    facts.routes.push(RouteFact {
        dest: net("0.0.0.0/0"),
        device: "eth0".into(),
        gateway: Some("192.0.2.1".parse().unwrap()),
        table: 254,
        protocol: 3,
        metric: 100,
    });
    for no in [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0/3",
        "::/3",
        "192.168.1.0/24",
        "192.168.0.0/16",
        "192.0.2.0/24",
        "2001:db8::/48",
        "127.0.0.0/8",
        "224.0.0.0/8",
    ] {
        assert!(!route_allowed(net(no), "", &facts), "{no}");
    }
    for yes in [
        "192.168.9.0/24",
        "10.0.0.0/8",
        "fd00:1::/64",
        "192.168.1.3/32",
    ] {
        assert!(route_allowed(net(yes), "", &facts), "{yes}");
    }
    // The spoke of a hub, as `wg-quick` writes it: its own address alone on the interface, and the
    // whole range behind the hub. The network's own address is not the server's way out.
    facts.links.push(LinkFact {
        name: "wg9".into(),
        up: true,
        addresses: vec![net("10.9.0.4/32")],
        mtu: 1420,
        bridge: false,
    });
    assert!(route_allowed(net("10.9.0.0/24"), "wg9", &facts));
    assert!(!route_allowed(net("10.9.0.0/24"), "wg0", &facts));
    assert!(!route_allowed(net("192.168.1.0/24"), "wg9", &facts));
}

#[test]
fn the_difference_is_named() {
    let (raw, state) = two();
    let (_, new) = apply(&raw, &state, &add("tablet", 5));
    let kinds = |a: &State, b: &State| {
        difference(a, b)
            .into_iter()
            .map(|e| (e.kind, e.name.unwrap_or_default()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kinds(&state, &new),
        [(EditKind::DeviceAdded, "tablet".into())]
    );
    assert_eq!(
        kinds(&new, &state),
        [(EditKind::DeviceRemoved, "tablet".into())]
    );
    let mut other = state.clone();
    other.networks[0].devices[0].name = "x".parse().unwrap();
    other.networks[0].port = 1;
    other.server.ipv6 = false;
    other.exits.push(Exit::ForestVpn {
        location: "smart".parse().unwrap(),
        when_down: WhenDown::Block,
    });
    assert_eq!(
        kinds(&state, &other),
        [
            (EditKind::NetworkChanged, "wg0".into()),
            (EditKind::DeviceChanged, "x".into()),
            (EditKind::ExitChanged, "ForestVPN".into()),
            (EditKind::SettingsChanged, String::new()),
        ]
    );
    assert!(difference(&state, &state).is_empty());
}

#[test]
fn the_mtu_follows_the_uplink() {
    let (_, state) = start();
    let mut net0 = state.networks[0].clone();
    let mut facts = Facts::default();
    assert_eq!(mtu(&net0, &facts), 1416);
    for (link, expected) in [(1500, 1416), (1400, 1320), (1300, 1280), (9000, 1416)] {
        facts.links = vec![LinkFact {
            name: "eth0".into(),
            up: true,
            addresses: vec![],
            mtu: link,
            bridge: false,
        }];
        facts.routes = vec![RouteFact {
            dest: net("0.0.0.0/0"),
            device: "eth0".into(),
            gateway: None,
            table: 254,
            protocol: 3,
            metric: 0,
        }];
        assert_eq!(mtu(&net0, &facts), expected);
    }
    net0.mtu = Some(1350);
    assert_eq!(mtu(&net0, &facts), 1350);
}

#[test]
fn the_device_file_has_one_gap_for_the_private_key() {
    let (raw, state) = start();
    let (_, state) = apply(&raw, &state, &add("phone", 3));
    let net0 = &state.networks[0];
    let file = |device: &Device, facts: &Facts| {
        conf::device_file(&state.server, net0, device, ClientKind::Wireguard, facts)
    };
    let got = file(&net0.devices[0], &Facts::default()).unwrap();
    let got = got.file.expose();
    assert_eq!(got.matches(KEY_GAP).count(), 1);
    for line in [
        "Address = 10.86.12.2/32, fd4c:91e2:77a0::2/128",
        "DNS = 10.86.12.1",
        "MTU = 1416",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "Endpoint = vpn.example.net:51820",
    ] {
        assert!(got.contains(line), "{line} in {got}");
    }
    assert!(!got.contains(crate::conf::tests::SERVER_KEY));

    let mut lan = net0.devices[0].clone();
    lan.access = Access::Lan;
    let mut facts = Facts::default();
    facts.links.push(LinkFact {
        name: "eth0".into(),
        up: true,
        addresses: vec![net("192.168.1.2/24")],
        mtu: 1500,
        bridge: false,
    });
    facts.routes.push(RouteFact {
        dest: net("0.0.0.0/0"),
        device: "eth0".into(),
        gateway: None,
        table: 254,
        protocol: 3,
        metric: 0,
    });
    let got = file(&lan, &facts).unwrap();
    assert!(
        got.file
            .expose()
            .contains("AllowedIPs = 10.86.12.0/24, fd4c:91e2:77a0::/64, 192.168.1.0/24\n"),
        "{}",
        got.file.expose()
    );
    lan.access = Access::Custom(vec![net("10.1.0.0/16")]);
    let got = file(&lan, &facts).unwrap();
    assert!(got.file.expose().contains("AllowedIPs = 10.1.0.0/16"));
}

#[test]
fn a_device_file_per_access_client_and_kind_of_device() {
    let (raw, state) = start();
    let (_, state) = apply(&raw, &state, &add("phone", 3));
    let file = |server: &Server, device: &Device, kind| {
        let net0 = &state.networks[0];
        let file = conf::device_file(server, net0, device, kind, &Facts::default());
        file.unwrap().file.expose().to_owned()
    };
    let phone = &state.networks[0].devices[0];
    let stock = ClientKind::Wireguard;

    // The resolver of the file is the server's address in the tunnel, so it has to be sent there.
    let mut custom = phone.clone();
    custom.access = Access::Custom(vec![net("10.1.0.0/16")]);
    let text = file(&state.server, &custom, stock);
    assert!(
        text.contains("AllowedIPs = 10.1.0.0/16, 10.86.12.1/32\n"),
        "{text}"
    );
    custom.access = Access::Custom(vec![net("10.0.0.0/8")]);
    let text = file(&state.server, &custom, stock);
    assert!(text.contains("AllowedIPs = 10.0.0.0/8\n"), "{text}");

    // An adopted device keeps its shared key, which never leaves the server.
    let mut adopted = phone.clone();
    adopted.admission = Admission::Active(DeviceKey {
        public: public(3),
        shared: Some(crate::tunnel::SecretKey::new([1; 32])),
    });
    let text = file(&state.server, &adopted, stock);
    assert!(text.contains("\nPresharedKey = <hidden>\n") && !text.contains("AQEB"));

    let mut no_six = state.server.clone();
    no_six.ipv6 = false;
    let text = file(&no_six, phone, stock);
    // Its own IPv6 is held in the tunnel, by an address that leads nowhere.
    assert!(
        text.contains("Address = 10.86.12.2/32, fd00::a56:c02/128\n") && text.contains(", ::/0\n"),
        "{text}"
    );
    let mut lan = phone.clone();
    lan.access = Access::Lan;
    let text = file(&no_six, &lan, stock);
    assert!(text.contains("Address = 10.86.12.2/32\n"), "{text}");
    assert!(!text.contains("fd4c"));

    // `fv` refuses a file with a DNS line; the file asks for post-quantum strictly.
    let text = file(&state.server, phone, ClientKind::Fvpnq);
    assert!(
        text.contains("\nObfuscation = required\nPostQuantum = require\n") && !text.contains("DNS")
    );
}

#[test]
fn on_a_kernel_without_ipv6_a_device_file_is_that_of_ipv6_off() {
    let (raw, state) = start();
    let (raw, state) = apply(&raw, &state, &add("phone", 3));
    let (_, state) = apply(&raw, &state, &add("router", 4));
    let mut net0 = state.networks[0].clone();
    net0.devices[1].site_lan = vec![net("2001:db8::/32")];
    let without = Facts {
        no_ipv6: true,
        ..Facts::default()
    };
    let mut off = state.server.clone();
    off.ipv6 = false;
    for access in [
        Access::Everything,
        Access::Lan,
        Access::Custom(vec![net("0.0.0.0/0"), net("::/0")]),
        Access::Custom(vec![net("2000::/3")]),
        Access::Custom(vec![net("10.0.0.0/8")]),
    ] {
        let mut device = net0.devices[0].clone();
        device.access = access;
        let file = |server: &Server, facts: &Facts| {
            let file = conf::device_file(server, &net0, &device, ClientKind::Wireguard, facts);
            file.unwrap().file.expose().to_owned()
        };
        let text = file(&state.server, &without);
        assert_eq!(text, file(&off, &Facts::default()));
        // A range of a family that the device has no address of is left out by some systems.
        let six = |key: &str| {
            let line = text.lines().find(|line| line.starts_with(key));
            line.unwrap().contains(':')
        };
        assert_eq!(six("Address"), six("AllowedIPs"), "{text}");
    }
}

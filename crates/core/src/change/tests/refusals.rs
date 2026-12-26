//! Every code that input can cause has a case here, and the clock.

use super::*;

fn refused(state: &State, what: &Change, ctx: &Ctx) -> Code {
    change(state, what, ctx).unwrap_err().code
}

fn with(edit: impl FnOnce(&mut NewDevice)) -> Change {
    let mut new = new_device("new", KeyOrLink::Key(public(9)));
    edit(&mut new);
    Change::AddDevice(new)
}

fn settings_edit(edit: SettingsEdit) -> Change {
    Change::EditSettings {
        etag: Etag::Any,
        edit,
    }
}

fn network_edit(edit: NetworkEdit) -> Change {
    Change::EditNetwork {
        name: "wg0".parse().unwrap(),
        etag: Etag::Any,
        edit,
    }
}

#[test]
fn input_is_refused_with_its_code() {
    let (_, state) = two();
    let phone = id(&state, 0);
    let c = ctx();
    let edit = |e: DeviceEdit| edit_of(&phone, e);
    let address = |a: &str| {
        edit(DeviceEdit {
            address: Some(a.parse().unwrap()),
            ..Default::default()
        })
    };
    let range = |r: &str| {
        network_edit(NetworkEdit {
            range: Some(net(r)),
            ..Default::default()
        })
    };
    let cases: Vec<(Change, Code)> = vec![
        (add("Phone", 9), Code::NameTaken),
        (add("other", 3), Code::KeyInvalid),
        (
            Change::AddDevice(new_device(
                "own",
                KeyOrLink::Key(state.networks[0].key.public().unwrap()),
            )),
            Code::KeyInvalid,
        ),
        (with(|d| d.ends = Some(NOW)), Code::DatePast),
        (
            with(|d| d.dns = DeviceDns::Address("0.0.0.0".parse().unwrap())),
            Code::DnsInvalid,
        ),
        (
            with(|d| d.access = Access::Custom(vec![])),
            Code::RangeInvalid,
        ),
        (
            with(|d| d.site_lan = vec![net("0.0.0.0/0")]),
            Code::RangeInvalid,
        ),
        (
            with(|d| d.site_lan = vec![net("10.86.12.0/25")]),
            Code::RangeClash,
        ),
        (
            with(|d| d.exit = Some("7101".parse().unwrap())),
            Code::NotFound,
        ),
        (
            with(|d| d.network = Some("wg7".parse().unwrap())),
            Code::NotFound,
        ),
        (address("10.86.12.3"), Code::AddressTaken),
        (address("10.86.12.1"), Code::AddressTaken),
        (address("10.86.13.3"), Code::AddressInvalid),
        (address("10.86.12.255"), Code::AddressInvalid),
        (
            edit(DeviceEdit {
                name: Some("LAPTOP".parse().unwrap()),
                ..Default::default()
            }),
            Code::NameTaken,
        ),
        (
            Change::EditDevice {
                id: phone.clone(),
                etag: "ffffffffffffffff".parse().unwrap(),
                edit: Default::default(),
            },
            Code::ChangedMeanwhile,
        ),
        (Change::Pause(Who::Person("nobody".into())), Code::NotFound),
        (Change::NewLink(phone.clone()), Code::LinkGone),
        (Change::CancelLink(phone.clone()), Code::LinkGone),
        (
            network_edit(NetworkEdit {
                port: Some(0),
                ..Default::default()
            }),
            Code::PortInvalid,
        ),
        (range("fd00::/64"), Code::RangeInvalid),
        (range("10.86.12.0/31"), Code::RangeInvalid),
        (range("10.5.0.0/30"), Code::RangeFull),
        (
            network_edit(NetworkEdit {
                mtu: Some(Some(100)),
                ..Default::default()
            }),
            Code::BadRequest,
        ),
        (
            network_edit(NetworkEdit {
                engine: Some(EngineKind::Fvpnq),
                ..Default::default()
            }),
            Code::EngineMissing,
        ),
        (
            Change::AddNetwork(NewNetwork {
                port: Some(51820),
                ..Default::default()
            }),
            Code::PortTaken,
        ),
        (
            Change::AddNetwork(NewNetwork {
                range: Some(net("10.86.12.0/24")),
                ..Default::default()
            }),
            Code::RangeClash,
        ),
        (
            settings_edit(SettingsEdit {
                dns: Some(ServerDns::Address("255.255.255.255".parse().unwrap())),
                ..Default::default()
            }),
            Code::DnsInvalid,
        ),
        (
            settings_edit(SettingsEdit {
                listen: Some("[::]:0".parse().unwrap()),
                ..Default::default()
            }),
            Code::PortInvalid,
        ),
        (
            settings_edit(SettingsEdit {
                new_device_exit: Some("7101".parse().unwrap()),
                ..Default::default()
            }),
            Code::NotFound,
        ),
        (
            Change::RemoveNetwork("wg7".parse().unwrap()),
            Code::NotFound,
        ),
        (Change::RemoveExit("7101".parse().unwrap()), Code::NotFound),
        (Change::RemoveAdmin("eve".into()), Code::NotFound),
        (Change::RemoveToken("eve".into()), Code::NotFound),
        (
            Change::AddToken(NewToken {
                name: "CI".parse().unwrap(),
                kind: TokenKind::All,
            }),
            Code::NameTaken,
        ),
    ];
    for (what, code) in cases {
        assert_eq!(refused(&state, &what, &c), code, "{what:?}");
    }

    let mut no_address = state.clone();
    no_address.server.address = None;
    assert_eq!(refused(&no_address, &add("x", 9), &c), Code::AddressNeeded);
    let mut full = state.clone();
    full.networks[0].address4 = net("10.86.12.1/30");
    assert_eq!(refused(&full, &add("x", 9), &c), Code::RangeFull);

    let mut outside = ctx();
    outside.way_in = WayIn::Address("203.0.113.9".parse().unwrap());
    let vpn = settings_edit(SettingsEdit {
        reachable: Some(Reachable::Vpn),
        ..Default::default()
    });
    assert_eq!(refused(&state, &vpn, &outside), Code::VpnOnlyRefused);

    let mut taken = ctx();
    taken.files = vec!["wg1".parse().unwrap()];
    let added = change(&state, &Change::AddNetwork(Default::default()), &taken).unwrap();
    assert_eq!(added.networks[1].name.as_str(), "wg2");
}

#[test]
fn a_key_already_there_is_refused_also_paused_or_in_another_network() {
    let (raw, state) = two();
    let (raw, state) = apply(&raw, &state, &Change::Pause(Who::Device(id(&state, 0))));
    let (_, state) = apply(&raw, &state, &Change::AddNetwork(Default::default()));
    let mut again = new_device("again", KeyOrLink::Key(public(3)));
    again.network = Some(state.networks[1].name.clone());
    let what = Change::AddDevice(again);
    assert_eq!(refused(&state, &what, &ctx()), Code::KeyInvalid);
    for key in [public(3), state.networks[1].key.public().unwrap()] {
        let replace = Change::Replace {
            id: id(&state, 1),
            key: KeyOrLink::Key(key),
        };
        assert_eq!(refused(&state, &replace, &ctx()), Code::KeyInvalid);
    }
}

#[test]
fn end_dates_and_the_clock() {
    let (raw, state) = two();
    let phone = id(&state, 0);
    let ends = |at| {
        edit_of(
            &phone,
            DeviceEdit {
                ends: Some(Some(at)),
                ..Default::default()
            },
        )
    };
    let (raw, state) = apply(&raw, &state, &ends(NOW + 60));
    let end = Change::End(vec![phone.clone()]);
    for (wall, ok, expected) in [
        (0, false, Err(Code::ClockUnsure)),
        (4_070_908_800, false, Err(Code::ClockUnsure)),
        (0, true, Ok(false)),
        (4_070_908_800, true, Ok(true)),
    ] {
        let mut c = ctx();
        (c.now.wall, c.clock_ok) = (wall, ok);
        let got = change(&state, &end, &c)
            .map(|s| matches!(s.networks[0].devices[0].admission, Admission::Ended { .. }))
            .map_err(|r| r.code);
        assert_eq!(got, expected, "{wall} {ok}");
    }
    let mut late = ctx();
    late.now.wall = NOW + 61;
    // A past date is refused only when the clock can be trusted.
    assert_eq!(refused(&state, &ends(NOW), &late), Code::DatePast);
    let mut unsure = late.clone();
    unsure.clock_ok = false;
    assert!(change(&state, &ends(NOW), &unsure).is_ok());

    let (raw, state) = apply_with(&raw, &state, &end, &late);
    assert!(text(&raw).contains("#~ # State = ended"));
    let resume = Change::Resume(Who::Device(phone.clone()));
    assert_eq!(refused(&state, &resume, &late), Code::DatePast);
    // A new date lets it in again.
    let (_, state) = apply_with(&raw, &state, &ends(NOW + 1000), &late);
    assert!(matches!(
        state.networks[0].devices[0].admission,
        Admission::Active(_)
    ));
}

#[test]
fn the_apps_switch_refuses_in_its_order() {
    let (raw, state) = two();
    let on = |spend| Change::ForestVpnApps {
        on: true,
        spend_connection: spend,
    };
    let mut c = ctx();
    c.host.exits_and_engines_off = true;
    c.forestvpn.openwrt = true;
    assert_eq!(refused(&state, &on(false), &c), Code::TurnedOffByHost);
    c.host.exits_and_engines_off = false;
    assert_eq!(refused(&state, &on(false), &c), Code::PackageOwnsRouting);
    c.forestvpn.openwrt = false;
    assert_eq!(refused(&state, &on(false), &c), Code::EngineUnavailable);
    c.forestvpn.apps_possible = true;
    assert_eq!(refused(&state, &on(false), &c), Code::EngineMissing);
    c.forestvpn.engine = true;
    assert_eq!(refused(&state, &on(false), &c), Code::LinkNeeded);
    (c.forestvpn.linked, c.forestvpn.free) = (true, true);
    assert_eq!(refused(&state, &on(false), &c), Code::FreeConnectionCost);
    let (raw, state) = apply_with(&raw, &state, &on(true), &c);
    assert!(state.server.forestvpn_apps);
    // Repeating it asks nothing and changes nothing; off is never refused.
    assert_eq!(change(&state, &on(false), &c).unwrap(), state);
    let off = Change::ForestVpnApps {
        on: false,
        spend_connection: false,
    };
    c.host.exits_and_engines_off = true;
    let (_, state) = apply_with(&raw, &state, &off, &c);
    assert!(!state.server.forestvpn_apps);
}

#[test]
fn exits_are_refused_where_they_cannot_be() {
    let (_, state) = two();
    let add = |spend| {
        Change::AddExit(NewExit::ForestVpn(NewForestVpnExit {
            location: "smart".parse().unwrap(),
            when_down: WhenDown::Block,
            devices: vec![],
            spend_connection: spend,
        }))
    };
    let mut c = ctx();
    c.host.exits_and_engines_off = true;
    assert_eq!(refused(&state, &add(false), &c), Code::TurnedOffByHost);
    let mut c = ctx();
    c.forestvpn.openwrt = true;
    assert_eq!(refused(&state, &add(false), &c), Code::PackageOwnsRouting);
    c.forestvpn.openwrt = false;
    assert_eq!(refused(&state, &add(false), &c), Code::EngineMissing);
    c.forestvpn.engine = true;
    c.forestvpn.free = true;
    assert_eq!(refused(&state, &add(false), &c), Code::FreeConnectionCost);
    let state = change(&state, &add(true), &c).unwrap();
    // Free runs out every day: not for new devices.
    let new_devices = settings_edit(SettingsEdit {
        new_device_exit: Some(ExitRef::Via(ExitId::ForestVpn)),
        ..Default::default()
    });
    assert_eq!(refused(&state, &new_devices, &c), Code::BadRequest);
}

#[test]
fn an_address_that_a_file_gives_another_device_as_its_second_is_taken() {
    let raw = bundle(&[
        (
            "wireguard/wg0.conf",
            &format!(
                "{}\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.86.12.2/32\n\n[Peer]\n# Name = nas\n\
                 PublicKey = {}\nAllowedIPs = 10.86.12.3/32, 10.86.12.7/32\n",
                wg0(),
                key(3),
                key(4)
            ),
        ),
        ("wgrest.conf", &settings()),
    ]);
    let (state, broken) = conf::state(&raw);
    assert_eq!(broken, []);
    let to_seven = |at| {
        let edit = DeviceEdit {
            address: Some("10.86.12.7".parse().unwrap()),
            ..Default::default()
        };
        edit_of(&id(&state, at), edit)
    };
    let refusal = change(&state, &to_seven(0), &ctx()).unwrap_err();
    assert_eq!(refusal.code, Code::AddressTaken);
    assert_eq!(
        refusal.values["name"],
        crate::code::Value::Text("nas".into())
    );
    // The device itself may take it.
    let (_, moved) = apply(&raw, &state, &to_seven(1));
    assert!(moved.networks[0].devices[1].site_lan.is_empty());
}

#[test]
fn a_network_gets_no_range_that_cannot_be_one() {
    let (_, state) = two();
    for range in [
        "127.0.0.0/16",
        "224.1.0.0/24",
        "0.1.0.0/16",
        "169.254.7.0/24",
        "240.0.0.0/8",
    ] {
        let new = NewNetwork {
            range: Some(net(range)),
            ..Default::default()
        };
        let what = Change::AddNetwork(new);
        assert_eq!(
            refused(&state, &what, &ctx()),
            Code::RangeInvalid,
            "{range}"
        );
    }
}

#[test]
fn a_pause_also_closes_an_open_link() {
    let (raw, state) = two();
    let mut new = new_device("guest", KeyOrLink::Link);
    new.person = Some("Rosa".parse().unwrap());
    let (raw, state) = apply(&raw, &state, &Change::AddDevice(new));
    let (_, state) = apply(&raw, &state, &Change::Pause(Who::Person("Rosa".into())));
    let used = Change::UseLink {
        code: ctx().secret,
        key: public(9),
    };
    assert_eq!(refused(&state, &used, &ctx()), Code::LinkGone);
}

#[test]
fn a_router_takes_no_exit_that_it_could_not_serve() {
    let (_, state) = two();
    let mut c = ctx();
    c.facts.openwrt = true;
    c.forestvpn.engine = true;
    // A provider's file waits: fw4 has no zone for it, so its devices would have no internet.
    let file = Change::AddExit(NewExit::File(NewFileExit {
        name: "provider".parse().unwrap(),
        file: Secret::new("[Interface]".to_owned()),
        when_down: WhenDown::Block,
        devices: Vec::new(),
    }));
    assert_eq!(refused(&state, &file, &c), Code::EngineUnavailable);
    // ForestVPN's router part is not there, whatever else the machine says.
    let forest = Change::AddExit(NewExit::ForestVpn(NewForestVpnExit {
        location: "de".parse().unwrap(),
        when_down: WhenDown::Block,
        devices: Vec::new(),
        spend_connection: true,
    }));
    assert_eq!(refused(&state, &forest, &c), Code::PackageOwnsRouting);
}

use super::*;
use crate::change::tests::ctx;
use crate::change::{change, write};
use crate::conf;
use crate::conf::tests::{bundle, key, SERVER_KEY};
use crate::model::*;

/// As `uci export network` prints it.
fn network() -> String {
    format!(
        "package network\n\nconfig interface 'lan'\n\toption proto 'static'\n\
         \nconfig interface 'wgrest_wg0'\n\toption proto 'wireguard'\n\
         \toption private_key '{SERVER_KEY}'\n\toption listen_port '51820'\n\
         \tlist addresses '10.86.12.1/24'\n\
         \nconfig wireguard_wgrest_wg0 'wgrest_k7m2q9x4'\n\toption description 'Blue laptop'\n\
         \toption public_key '{}'\n\tlist allowed_ips '10.86.12.3/32'\n\
         \tlist allowed_ips '192.168.9.0/24'\n\toption wgrest_person 'Rosa'\n\
         \nconfig interface 'other'\n\toption proto 'wireguard'\n",
        key(3)
    )
}

fn settings() -> String {
    "package wgrest\n\nconfig server 'server'\n\toption wgrest_address 'vpn.example.net'\n\
     \toption wgrest_ipv6 '0'\n\toption wgrest_forestvpn_apps '1'\n"
        .to_owned()
}

fn router() -> Bundle {
    bundle(&[("uci/network", &network()), ("uci/wgrest", &settings())])
}

#[test]
fn a_file_is_written_back_with_the_same_bytes() {
    for text in ["", "package x\n", &network(), network().trim_end()] {
        assert_eq!(parse(text).unwrap().to_string(), *text);
    }
}

#[test]
fn the_sections_of_our_networks_are_read() {
    let (state, broken) = conf::state(&router());
    assert_eq!(broken, []);
    assert_eq!(state.networks.len(), 1);
    let net = &state.networks[0];
    assert_eq!(net.name.as_str(), "wgrest_wg0");
    let device = &net.devices[0];
    assert_eq!(
        (device.id.as_str(), device.name.as_str()),
        ("k7m2q9x4", "Blue laptop")
    );
    assert_eq!(device.site_lan, ["192.168.9.0/24".parse().unwrap()]);
    assert!(!state.server.ipv6 && state.server.forestvpn_apps);
    assert_eq!(state, super::state(&router()).0);
}

fn on_router() -> crate::wire::Ctx {
    let mut ctx = ctx();
    ctx.facts.openwrt = true;
    ctx
}

fn run(raw: &Bundle, what: &Change) -> Bundle {
    let old = conf::state(raw).0;
    let new = change(&old, what, &on_router()).unwrap();
    let out = write(raw, &old, &new, what).unwrap();
    let (read, broken) = conf::state(&out);
    assert_eq!(broken, []);
    assert_eq!(read, new, "{what:?}");
    out
}

fn text(raw: &Bundle) -> &str {
    raw.files[&BundleFile::UciNetwork].expose()
}

#[test]
fn a_router_stays_a_router_and_foreign_sections_are_not_touched() {
    let raw = router();
    let add = Change::AddDevice(NewDevice {
        name: "phone's".parse().unwrap(),
        network: None,
        person: None,
        note: None,
        access: Default::default(),
        dns: Default::default(),
        exit: None,
        ends: None,
        site_lan: vec![],
        key: KeyOrLink::Key(key(4).try_into().unwrap()),
    });
    let added = run(&raw, &add);
    assert!(text(&added).starts_with(&network()));
    assert!(text(&added).contains("config wireguard_wgrest_wg0 'wgrest_"));
    assert!(added
        .files
        .keys()
        .all(|f| !matches!(f, BundleFile::WireGuard(_))));
    let id: DeviceId = "k7m2q9x4".parse().unwrap();
    let paused = run(&raw, &Change::Pause(Who::Device(id.clone())));
    assert!(text(&paused).contains("\toption disabled '1'\n"));
    let resumed = run(&paused, &Change::Resume(Who::Device(id.clone())));
    assert_eq!(text(&resumed), network());
    let removed = run(&raw, &Change::Remove(Who::Device(id)));
    assert!(!text(&removed).contains("Blue laptop") && text(&removed).contains("'other'"));
    let gone = run(&raw, &Change::RemoveNetwork("wgrest_wg0".parse().unwrap()));
    assert!(text(&gone).contains("'lan'") && text(&gone).contains("'other'"));
    assert!(!text(&gone).contains("wgrest_"));
    let more = run(&raw, &Change::AddNetwork(Default::default()));
    assert!(text(&more).contains("config interface 'wgrest_wg1'"));

    // A router that has nothing of ours yet still is one.
    let empty = bundle(&[("uci/network", "")]);
    let first = run(&empty, &Change::AddNetwork(Default::default()));
    assert!(text(&first).contains("option proto 'wireguard'"));
    assert!(first
        .files
        .keys()
        .all(|f| !matches!(f, BundleFile::WireGuard(_))));
}

#[test]
fn a_backup_crosses_between_linux_and_a_router() {
    let linux = bundle(&[
        ("wireguard/wg0.conf", &conf::tests::wg0()),
        ("wgrest.conf", &conf::tests::settings()),
    ]);
    let empty = bundle(&[("uci/network", ""), ("uci/firewall", "keep me")]);
    let restore = Change::Restore {
        bundle: Box::new(linux.clone()),
        commands: false,
    };
    let new = change(&State::default(), &restore, &on_router()).unwrap();
    let on_router = write(&empty, &State::default(), &new, &restore).unwrap();
    let (read, broken) = conf::state(&on_router);
    assert_eq!(broken, []);
    assert_eq!(read.networks[0].name.as_str(), "wgrest_wg0");
    assert_eq!(read.tokens, new.tokens);
    assert_eq!(
        on_router.files[&BundleFile::UciFirewall].expose(),
        "keep me"
    );
    let back = Change::Restore {
        bundle: Box::new(on_router),
        commands: false,
    };
    let new = change(&State::default(), &back, &ctx()).unwrap();
    let on_linux = write(&bundle(&[]), &State::default(), &new, &back).unwrap();
    assert!(on_linux
        .files
        .keys()
        .any(|f| matches!(f, BundleFile::WireGuard(_))));
    assert_eq!(conf::state(&on_linux).0, new);
}

#[test]
fn a_bad_value_is_named() {
    let bad = network().replace("'51820'", "'x'");
    let (state, broken) = conf::state(&bundle(&[("uci/network", &bad)]));
    assert!(state.networks.is_empty());
    assert_eq!(
        (broken[0].file.as_str(), broken[0].code),
        ("uci/network", Code::FileInvalid)
    );
    assert!(parse("config 'unterminated\n").is_err());
}

proptest::proptest! {
    #[test]
    fn parse_and_print_is_the_identity(text in "(\\PC|\r|\n|config |option |list |'| )*") {
        if let Ok(conf) = parse(&text) {
            proptest::prop_assert_eq!(conf.to_string(), text.clone());
        }
        let _ = state(&bundle(&[("uci/network", &text), ("uci/wgrest", &text)]));
    }
}

#[test]
fn a_value_cannot_bring_a_line_of_its_own() {
    // Restored on Linux it would become a line of a file that `wg-quick` runs as root.
    let bad = network().replace(
        "option public_key",
        "option endpoint_host 'a\nPostUp = evil\n'\n\toption public_key",
    );
    let (state, broken) = conf::state(&bundle(&[("uci/network", &bad)]));
    assert!(state.networks.is_empty());
    assert_eq!(broken[0].code, Code::FileInvalid);
}

#[test]
fn a_restore_brings_no_section_that_is_not_ours() {
    // In the same file netifd would run what they say.
    let theirs = network().replace(
        "\nconfig interface 'other'",
        "\nconfig interface 'wgrest_wg0'\n\toption proto 'ppp'\n\toption pppd_options 'pty evil'\n\
         \nconfig interface 'other'",
    );
    let backup = bundle(&[("uci/network", &theirs), ("uci/wgrest", &settings())]);
    let what = Change::Restore {
        bundle: Box::new(backup),
        commands: false,
    };
    let out = run(&bundle(&[("uci/network", "")]), &what);
    for no in ["evil", "ppp", "'lan'", "'other'"] {
        assert!(!text(&out).contains(no), "{no}: {}", text(&out));
    }
    let at = network().find("config interface 'wgrest_wg0'").unwrap();
    let end = network().find("\nconfig interface 'other'").unwrap();
    let ours = format!("package network\n\n{}", &network()[at..end]);
    assert_eq!(text(&out).trim_end(), ours.trim_end());
}

#[test]
fn what_uci_would_read_in_another_way_is_refused() {
    for bad in [
        "config interface 'x'\n\toption proto wireguard;option proto ppp\n",
        "config interface 'x'\n\toption proto 'wireguard' 'ppp'\n",
        "config interface 'x'\n\toption proto\n",
        "config interface 'x' 'y'\n",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    let comment = "config interface 'x'\n\toption proto wireguard#none\n";
    assert_eq!(
        sections(comment).unwrap()[0].value("proto"),
        Some("wireguard")
    );
}

#[test]
fn an_interface_that_luci_switched_off_is_stopped() {
    let off = network().replacen("'wireguard'\n", "'wireguard'\n\toption disabled '1'\n", 1);
    let raw = bundle(&[("uci/network", &off), ("uci/wgrest", &settings())]);
    assert!(conf::state(&raw).0.networks[0].stopped);
    // Each word that the router's scripts take as yes.
    let peer = network().replace(
        "option description",
        "option disabled 'true'\n\toption description",
    );
    let device = conf::state(&bundle(&[("uci/network", &peer)])).0.networks[0].devices[0].clone();
    assert!(matches!(device.admission, Admission::Paused { .. }));
    let started = run(&raw, &Change::Start("wgrest_wg0".parse().unwrap()));
    assert_eq!(text(&started), network());
}

#[test]
fn the_switch_for_the_apps_goes_to_the_routers_file_and_back() {
    let raw = router();
    let switch = |on| Change::ForestVpnApps {
        on,
        spend_connection: false,
    };
    let off = run(&raw, &switch(false));
    let settings_of = |raw: &Bundle| raw.files[&BundleFile::UciWgrest].expose().to_owned();
    assert!(!settings_of(&off).contains("forestvpn_apps"));
    let mut state = conf::state(&off).0;
    state.server.forestvpn_apps = true;
    let old = conf::state(&off).0;
    let on = write(&off, &old, &state, &switch(true)).unwrap();
    assert_eq!(settings_of(&on), settings());
}

#[test]
fn a_name_from_luci_is_read_without_the_spaces_around_it() {
    let text = network().replace("'Blue laptop'", "' Blue laptop '");
    let (state, broken) = conf::state(&bundle(&[("uci/network", &text)]));
    assert_eq!(broken, []);
    assert_eq!(state.networks[0].devices[0].name.as_str(), "Blue laptop");
}

#[test]
fn what_the_server_is_called_is_read_back_as_it_was_written() {
    // `Address` is also the word of an interface, where netifd wants `addresses`.
    let edit = Change::EditSettings {
        etag: Etag::Any,
        edit: SettingsEdit {
            address: Some("203.0.113.9".parse().unwrap()),
            ..Default::default()
        },
    };
    let new = run(&router(), &edit);
    let read = conf::state(&new).0;
    assert_eq!(
        read.server.address.map(|a| a.to_string()),
        Some("203.0.113.9".to_owned())
    );
}

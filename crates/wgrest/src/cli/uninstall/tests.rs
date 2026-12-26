//! What uninstall would do to a server.

use wgrest_core::conf;
use wgrest_core::model::{Bundle, BundleFile, Secret, State, WhenDown};

use super::{changed_outside, lost, plan};

fn key(n: u8) -> String {
    wgrest_core::tunnel::base64_key(&[n; 32])
}

fn network(adopted: &str, port: u16, third: u8, devices: &str) -> String {
    format!(
        "[Interface]\n{adopted}PrivateKey = {}\nAddress = 10.0.{third}.1/24\n\
         ListenPort = {port}\n{devices}",
        key(third + 1)
    )
}

fn device(name: &str, n: u8, exit: &str) -> String {
    format!(
        "\n[Peer]\n# Name = {name}\n{exit}PublicKey = {}\nAllowedIPs = 10.0.0.{n}/32\n",
        key(n + 40)
    )
}

fn server(stopped: bool) -> State {
    let through = "# Exit = forestvpn\n";
    let mut devices = device("plain", 2, "") + &device("away", 3, through);
    devices += &format!(
        "\n#~ [Peer]\n#~ # Name = resting\n#~ # Exit = forestvpn\n#~ # State = paused\n\
         #~ # Since = 5\n#~ PublicKey = {}\n#~ AllowedIPs = 10.0.0.4/32\n",
        key(44)
    );
    let second = if stopped {
        "# Adopted = wg-quick\n# Stopped = yes\n"
    } else {
        "# Adopted = wg-quick\n"
    };
    let files = [
        (
            "wireguard/wg0.conf",
            network("# Adopted = none\n", 51820, 0, &devices),
        ),
        ("wireguard/wg1.conf", network(second, 51821, 1, "")),
        (
            "exits/forestvpn.conf",
            "[ForestVPN]\n# Location = smart\n".to_owned(),
        ),
        ("wgrest.conf", "[Server]\n# ForestVPNApps = on\n".to_owned()),
    ];
    let files = files
        .into_iter()
        .map(|(n, t)| (n.parse::<BundleFile>().unwrap(), Secret::new(t)))
        .collect();
    let bundle = Bundle {
        format: Bundle::FORMAT,
        wgrest: "3.0.0".into(),
        made: 0,
        files,
        rest: Default::default(),
    };
    let (state, broken) = conf::state(&bundle);
    assert_eq!(broken, []);
    state
}

#[test]
fn devices_on_an_exit_that_blocks_are_switched_off() {
    let found = plan(&server(false), false);
    let off: Vec<&str> = found.off.iter().map(|(_, name)| name.as_str()).collect();
    assert_eq!(off, ["away"]);
    assert!(found.moved.is_empty());
    assert!(found.apps);
    let by_hand: Vec<&str> = found.by_hand.iter().map(|n| n.as_str()).collect();
    assert_eq!(by_hand, ["wg0"]);
    assert_eq!(found.wg_quick, [("wg1".parse().unwrap(), true)]);
}

#[test]
fn a_stopped_network_is_switched_on_at_boot_and_not_started() {
    let found = plan(&server(true), false);
    assert_eq!(found.wg_quick, [("wg1".parse().unwrap(), false)]);
}

#[test]
fn devices_that_would_leave_from_the_server_are_named() {
    let found = plan(&server(false), true);
    assert!(found.off.is_empty());
    assert_eq!(found.moved, ["away"]);
    let mut state = server(false);
    for exit in &mut state.exits {
        if let wgrest_core::model::Exit::ForestVpn { when_down, .. } = exit {
            *when_down = WhenDown::Direct;
        }
    }
    let found = plan(&state, false);
    assert!(found.off.is_empty());
    assert_eq!(found.moved, ["away"]);
}

#[test]
fn a_login_that_comes_through_a_tunnel_nothing_will_start_is_named() {
    let state = server(false);
    let by = |from: &str| lost(&state, &plan(&state, false), from);
    let said = by("10.0.0.3 51000 10.0.0.1 22").unwrap();
    assert!(said.contains("through wg0"), "{said}");
    // `wg-quick@` starts this one again, and this address is in no tunnel.
    assert_eq!(by("10.0.1.3 51000 10.0.1.1 22"), None);
    assert_eq!(by("192.0.2.7 51000 192.0.2.1 22"), None);
    assert_eq!(by(""), None);
}

#[test]
fn a_login_from_a_device_that_is_switched_off_is_named() {
    let mut state = server(false);
    state.networks[0].adopted = wgrest_core::model::StartedBy::WgQuick;
    let by = |from: &str, direct| lost(&state, &plan(&state, direct), from);
    let said = by("10.0.0.3 51000 10.0.0.1 22", false).unwrap();
    assert!(said.contains("comes from away"), "{said}");
    assert_eq!(by("10.0.0.3 51000 10.0.0.1 22", true), None);
    assert_eq!(by("10.0.0.2 51000 10.0.0.1 22", false), None);
}

#[test]
fn devices_with_an_end_date_that_nothing_will_keep_are_named() {
    let mut state = server(false);
    for device in &mut state.networks[0].devices {
        device.ends = Some(2_000_000_000);
    }
    // The paused one stays out by its file.
    assert_eq!(plan(&state, false).ends, ["plain", "away"]);
}

#[test]
fn a_change_from_outside_is_undone_by_a_command_only_where_one_can() {
    let server = changed_outside("wg0", false);
    assert!(server.contains("wgrest apply wg0 --undo"), "{server}");
    // The start of the container takes the edit over, and then there is nothing to undo.
    let container = changed_outside("wg0", true);
    assert!(!container.contains("--undo"), "{container}");
    assert!(container.contains("docker compose start"), "{container}");
}

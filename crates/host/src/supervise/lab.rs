//! The shipped units with a probe in place of the engine, on a machine with systemd. Run by
//! `tests/netns/exits.sh`, which installs the units and takes everything away again.

use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use super::{network_unit, Systemd};
use crate::forestvpn::unit;
use crate::seams::{Supervisor, Unit, UnitName};

const RUN: &str = "/run/forestvpn";

fn wait_for(seconds: u64, what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !done() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn report(name: &str) -> String {
    let path = format!("{RUN}/probe.{name}");
    wait_for(20, &path, || {
        std::fs::read_to_string(&path).is_ok_and(|t| t.ends_with("done\n"))
    });
    std::fs::read_to_string(path).unwrap()
}

fn main_pid(name: &str) -> String {
    let out = Command::new("systemctl")
        .args(["show", "-p", "MainPID", "--value", name])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
#[ignore = "needs root, systemd and the units of packaging: tests/netns/exits.sh"]
fn the_shipped_units_see_only_their_own_and_never_give_up() {
    let probe = PathBuf::from(std::env::var("WGREST_PROBE").expect("WGREST_PROBE"));
    let systemd = Systemd::default();
    let probed = |mut u: Unit| {
        u.program = probe.clone();
        u
    };

    for u in [
        probed(unit(true)),
        probed(network_unit(&"wgt0".parse().unwrap())),
    ] {
        let name = u.name.to_string();
        systemd.ensure(&u).unwrap();
        let which = u.args.first().unwrap().as_str();
        assert_eq!(
            report(which),
            "done\n",
            "{name} can open what is not its own"
        );
        // Once more changes nothing.
        let pid = main_pid(&name);
        systemd.ensure(&u).unwrap();
        assert_eq!(main_pid(&name), pid);
        systemd.stop(u.name.clone()).unwrap();
        assert!(!systemd.running(u.name).unwrap());
    }

    // Its port is taken for 30 s: many failed starts in a row, and it still comes up.
    let held = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut u = probed(unit(false));
    u.args = vec![
        "port".to_owned(),
        held.local_addr().unwrap().port().to_string(),
    ];
    systemd.ensure(&u).unwrap();
    std::thread::sleep(Duration::from_secs(30));
    drop(held);
    wait_for(90, "the port is free and the unit runs", || {
        std::fs::read_to_string(format!("{RUN}/probe.port")).is_ok_and(|t| t.ends_with("done\n"))
    });
    assert!(systemd.running(UnitName::Exit).unwrap());
    systemd.stop(UnitName::Exit).unwrap();

    // An engine that does not listen when it is asked to end is gone all the same.
    u.args = vec!["deaf".to_owned()];
    systemd.ensure(&u).unwrap();
    report("deaf");
    systemd.stop(UnitName::Exit).unwrap();
    assert!(!systemd.running(UnitName::Exit).unwrap());
}

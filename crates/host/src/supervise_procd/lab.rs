//! `Procd` on a real router, with a script in place of the engine. Run by
//! `tests/lab/openwrt/run.sh`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{Duration, Instant};

use super::*;

const PROBE: &str = "/tmp/wgrest-probe";

fn pid() -> String {
    let out = Command::new("pgrep")
        .args(["-f", "sleep 1000"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn wait_for(seconds: u64, what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !done() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
#[ignore = "needs an OpenWrt router: tests/lab/openwrt/run.sh"]
fn lab_runs_an_engine_under_procd() {
    fs::write(PROBE, "#!/bin/sh\nexec sleep \"$1\"\n").unwrap();
    fs::set_permissions(PROBE, fs::Permissions::from_mode(0o755)).unwrap();
    let procd = Procd::default();
    let mut unit = Unit {
        name: UnitName::Network("wgrest_wg1".parse().unwrap()),
        program: PROBE.into(),
        args: vec!["1000".to_owned()],
    };
    let name = unit.name.clone();
    procd.ensure(&unit).unwrap();
    wait_for(10, "it runs", || !pid().is_empty());
    assert!(procd.running(name.clone()).unwrap());
    // The same definition once more leaves it alone.
    let first = pid();
    procd.ensure(&unit).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(pid(), first);
    // One that dies comes back, again and again.
    for _ in 0..7 {
        let old = pid();
        Command::new("kill").args(["-9", &old]).status().unwrap();
        wait_for(20, "it is back", || !pid().is_empty() && pid() != old);
    }
    // Another definition starts it anew.
    unit.args = vec!["1001".to_owned()];
    procd.ensure(&unit).unwrap();
    wait_for(20, "the old one is gone", || pid().is_empty());
    procd.stop(name.clone()).unwrap();
    assert!(!procd.running(name.clone()).unwrap());
    procd.stop(name).unwrap();
}

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use wgrest_core::change::route_allowed;
use wgrest_core::code::Code;
use wgrest_core::model::{
    Access, Admission, Device, DeviceDns, DeviceKey, EngineKind, ExitRef, LanMode, Network,
    StartedBy,
};
use wgrest_core::tunnel::{base64_key, IpNet, PublicKey, SecretKey};
use wgrest_core::wire::Facts;

use super::{children, network_unit, render, Child, Systemd};
use crate::seams::{Supervisor, Unit, UnitName};

fn public(n: u8) -> PublicKey {
    SecretKey::new([n; 32]).public().unwrap()
}

fn device(id: &str, admission: Admission, host: u8) -> Device {
    Device {
        id: id.parse().unwrap(),
        name: "Phone".parse().unwrap(),
        person: None,
        note: None,
        access: Access::Everything,
        dns: DeviceDns::Auto,
        exit: ExitRef::Direct,
        ends: None,
        address4: Some([10, 86, 12, host].into()),
        address6: None,
        site_lan: Vec::new(),
        endpoint: None,
        keepalive: 0,
        old_address: None,
        admission,
    }
}

fn network() -> Network {
    let key = |n| DeviceKey {
        public: public(n),
        shared: None,
    };
    let mut site = device(
        "bbbbbbbb",
        Admission::Active(DeviceKey {
            public: public(3),
            shared: Some(SecretKey::new([9; 32])),
        }),
        3,
    );
    site.site_lan = vec![
        "192.168.50.0/24".parse().unwrap(),
        "0.0.0.0/0".parse().unwrap(),
    ];
    site.endpoint = Some("203.0.113.5:51820".to_owned());
    site.keepalive = 25;
    Network {
        name: "wg1".parse().unwrap(),
        title: None,
        key: SecretKey::new([1; 32]),
        port: 51821,
        address4: "10.86.12.1/24".parse().unwrap(),
        address6: None,
        mtu: Some(1380),
        engine: EngineKind::Fvpnq,
        lan: LanMode::Nat,
        stopped: false,
        adopted: StartedBy::Nothing,
        routes: true,
        devices: vec![
            device("aaaaaaaa", Admission::Active(key(2)), 2),
            site,
            device(
                "cccccccc",
                Admission::Paused {
                    key: key(4),
                    since: 1,
                },
                4,
            ),
            device(
                "dddddddd",
                Admission::Ended {
                    key: key(5),
                    since: 1,
                },
                5,
            ),
            device("eeeeeeee", Admission::Waiting(None), 6),
        ],
    }
}

#[test]
fn the_engine_file_holds_who_may_connect_and_never_a_command() {
    let net = network();
    let text = render(&net, &Facts::default()).unwrap();
    for line in [
        "Obfuscation = auto",
        "PostQuantum = respond",
        "AdvertisedPorts = off",
        "ListenPort = 51821",
    ] {
        assert!(text.lines().any(|l| l == line), "{line} in\n{text}");
    }
    assert!(text.contains(&format!("PrivateKey = {}", base64_key(net.key.expose()))));
    assert!(text.contains(&format!("PresharedKey = {}", base64_key(&[9; 32]))));
    assert!(text.contains("Endpoint = 203.0.113.5:51820"));
    assert!(text.contains("PersistentKeepalive = 25"));
    assert_eq!(text.matches("[Peer]").count(), 2);
    for n in [4, 5] {
        assert!(
            !text.contains(&public(n).to_string()),
            "paused or ended\n{text}"
        );
    }
    let lower = text.to_lowercase();
    for word in [
        "postup",
        "preup",
        "predown",
        "postdown",
        "dns",
        "table",
        "mtu",
        "address =",
    ] {
        assert!(!lower.contains(word), "{word} in\n{text}");
    }
    // The engine adds routes for what it is given, so a range that gets none is left out.
    assert!(!text.contains("0.0.0.0/0"));
    let lan: IpNet = "192.168.50.0/24".parse().unwrap();
    assert_eq!(
        text.contains("192.168.50.0/24"),
        route_allowed(lan, "", &Facts::default())
    );
    let mut off = net;
    off.routes = false;
    assert!(!render(&off, &Facts::default())
        .unwrap()
        .contains("192.168.50.0/24"));
}

/// A `systemctl` that writes down what it is asked; a unit is active once started.
fn systemd(name: &str) -> (Systemd, PathBuf) {
    let dir = std::env::temp_dir().join(format!("wgrest-sd-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("systemctl");
    let log = dir.join("asked");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\necho \"$*\" >>{log}\ncase \"$1\" in\n\
             is-active) [ -e {dir}/active ] && {{ echo active; exit 0; }}\n\
             [ -e {dir}/restarting ] && echo activating; exit 3 ;;\n\
             show) cat {dir}/shown 2>/dev/null ;;\n\
             start|restart) touch {dir}/active ;;\n\
             stop) rm -f {dir}/active {dir}/restarting ;;\nesac\n",
            log = log.display(),
            dir = dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let systemd = Systemd {
        units: dir.join("units"),
        systemctl: script.to_str().unwrap().to_owned(),
    };
    (systemd, dir)
}

fn asked(dir: &std::path::Path) -> Vec<String> {
    let text = fs::read_to_string(dir.join("asked")).unwrap_or_default();
    let _ = fs::remove_file(dir.join("asked"));
    text.lines().map(str::to_owned).collect()
}

fn exit_unit(args: &[&str]) -> Unit {
    Unit {
        name: UnitName::Exit,
        program: "/var/lib/wgrest/engine/0.30.0/fv".into(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
    }
}

#[test]
fn systemd_starts_what_does_not_run_and_restarts_only_a_new_definition() {
    let (systemd, dir) = systemd("ensure");
    systemd.ensure(&exit_unit(&["up", "--ctl"])).unwrap();
    assert_eq!(
        asked(&dir),
        ["daemon-reload", "restart --no-block wgrest-exit.service"]
    );
    let drop_in = fs::read_to_string(dir.join("units/wgrest-exit.service.d/exec.conf")).unwrap();
    assert_eq!(
        drop_in,
        "[Service]\nExecStart=\nExecStart=/var/lib/wgrest/engine/0.30.0/fv up --ctl\n"
    );
    systemd.ensure(&exit_unit(&["up", "--ctl"])).unwrap();
    assert_eq!(
        asked(&dir),
        [
            "is-active wgrest-exit.service",
            "show -p NRestarts -p ActiveEnterTimestampMonotonic wgrest-exit.service"
        ]
    );
    fs::remove_file(dir.join("active")).unwrap();
    systemd.ensure(&exit_unit(&["up", "--ctl"])).unwrap();
    assert_eq!(
        asked(&dir).last().unwrap(),
        "start --no-block wgrest-exit.service"
    );
    systemd
        .ensure(&exit_unit(&["up", "--ctl", "--mesh"]))
        .unwrap();
    assert_eq!(
        asked(&dir),
        ["daemon-reload", "restart --no-block wgrest-exit.service"]
    );
    assert!(systemd.running(UnitName::Exit).unwrap());
    systemd.stop(UnitName::Exit).unwrap();
    assert!(!systemd.running(UnitName::Exit).unwrap());
}

#[test]
fn a_unit_that_systemd_restarts_is_left_to_its_pauses_and_can_be_stopped() {
    let (systemd, dir) = systemd("dies");
    systemd.ensure(&exit_unit(&["up"])).unwrap();
    fs::rename(dir.join("active"), dir.join("restarting")).unwrap();
    asked(&dir);
    systemd.ensure(&exit_unit(&["up"])).unwrap();
    assert_eq!(asked(&dir), ["is-active wgrest-exit.service"]);
    assert!(systemd.running(UnitName::Exit).unwrap());
    systemd.stop(UnitName::Exit).unwrap();
    assert!(!systemd.running(UnitName::Exit).unwrap());
}

/// systemd counts the restarts of a unit for ever, and its pause grows with them.
#[test]
fn a_unit_that_has_been_sound_for_a_minute_starts_its_pauses_anew() {
    let (systemd, dir) = systemd("sound");
    systemd.ensure(&exit_unit(&["up"])).unwrap();
    let reset = "reset-failed wgrest-exit.service".to_owned();
    // On systemd's own clock. In an LXC container /proc/uptime is another one.
    let now = crate::sys::monotonic_time().unwrap();
    for (restarts, ago, expected) in [(3, 70, true), (3, 10, false), (0, 70, false)] {
        let since = now.saturating_sub(Duration::from_secs(ago)).as_micros();
        let shown = format!("NRestarts={restarts}\nActiveEnterTimestampMonotonic={since}\n");
        fs::write(dir.join("shown"), shown).unwrap();
        asked(&dir);
        systemd.ensure(&exit_unit(&["up"])).unwrap();
        assert_eq!(asked(&dir).contains(&reset), expected, "{restarts} {ago}");
    }
}

#[test]
fn a_definition_that_was_written_but_never_applied_is_applied() {
    let (systemd, dir) = systemd("cut");
    systemd.ensure(&exit_unit(&["up", "--ctl"])).unwrap();
    asked(&dir);
    // The keeper was killed right after it wrote the next one, and the old one still runs.
    let next = "[Service]\nExecStart=\nExecStart=/var/lib/wgrest/engine/0.31.0/fv up --ctl\n";
    fs::write(dir.join("units/wgrest-exit.service.d/exec.conf"), next).unwrap();
    let mut unit = exit_unit(&["up", "--ctl"]);
    unit.program = "/var/lib/wgrest/engine/0.31.0/fv".into();
    systemd.ensure(&unit).unwrap();
    assert_eq!(
        asked(&dir),
        ["daemon-reload", "restart --no-block wgrest-exit.service"]
    );
}

#[test]
fn a_systemctl_that_cannot_ask_never_says_that_a_unit_is_stopped() {
    let (systemd, dir) = systemd("bus");
    systemd.ensure(&exit_unit(&["up"])).unwrap();
    fs::write(dir.join("systemctl"), "#!/bin/sh\nexit 1\n").unwrap();
    assert!(systemd.stop(UnitName::Exit).is_err());
    assert!(systemd.running(UnitName::Exit).is_err());
}

#[test]
fn a_unit_without_an_engine_or_with_a_word_that_is_two_is_not_started() {
    let (systemd, dir) = systemd("refuse");
    let mut unit = exit_unit(&["up"]);
    unit.program = PathBuf::new();
    assert_eq!(systemd.ensure(&unit).unwrap_err().code, Code::EngineMissing);
    for word in ["a b", "a\nExecStartPost=/bin/sh", "%h", "$X", "\"", ";"] {
        assert!(systemd.ensure(&exit_unit(&[word])).is_err(), "{word}");
    }
    assert_eq!(asked(&dir), Vec::<String>::new());
}

#[test]
fn a_network_runs_the_engine_with_its_file() {
    let unit = network_unit(&"wg1".parse().unwrap());
    assert_eq!(unit.name.to_string(), "wgrest-fv@wg1.service");
    assert_eq!(
        unit.args,
        [
            "run",
            "--iface",
            "wg1",
            "--config",
            "/run/wgrest/fv/wg1.conf"
        ]
    );
}

/// The list of children is one for the whole process.
static CHILDREN_TESTS: Mutex<()> = Mutex::new(());

#[test]
fn children_are_started_once_replaced_on_change_and_ended() {
    let _alone = CHILDREN_TESTS.lock().unwrap();
    let child = Child::default();
    let unit = |seconds: &str| Unit {
        name: UnitName::Network("wg9".parse().unwrap()),
        program: "/bin/sleep".into(),
        args: vec![seconds.to_owned()],
    };
    let name = unit("1").name;
    child.ensure(&unit("30")).unwrap();
    let first = children();
    assert_eq!(first.len(), 1);
    child.ensure(&unit("30")).unwrap();
    assert_eq!(children(), first);
    assert!(child.running(name.clone()).unwrap());
    child.ensure(&unit("31")).unwrap();
    assert_ne!(children(), first);
    assert_eq!(children().len(), 1);
    child.stop(name.clone()).unwrap();
    assert!(!child.running(name.clone()).unwrap());
    assert_eq!(children(), Vec::<u32>::new());
    child.stop(name.clone()).unwrap();
    // One that ended by itself is started again.
    let t = Instant::now();
    child.ensure_at(&unit("0"), t).unwrap();
    ended(&child, &name);
    child
        .ensure_at(&unit("0"), t + Duration::from_secs(1))
        .unwrap();
    assert_eq!(children().len(), 1);
    ended(&child, &name);
    child.stop(name.clone()).unwrap();
    assert!(!child.running(name.clone()).unwrap());
}

/// Until the child that runs now has ended and is collected; the unit is still to run.
fn ended(child: &Child, name: &UnitName) {
    while !children().is_empty() {
        assert!(child.running(name.clone()).unwrap());
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_child_that_ends_at_its_start_is_started_again_after_longer_and_longer_pauses() {
    let _alone = CHILDREN_TESTS.lock().unwrap();
    let child = Child::default();
    let unit = Unit {
        name: UnitName::Exit,
        program: "/bin/true".into(),
        args: Vec::new(),
    };
    let mut at = Instant::now();
    child.ensure_at(&unit, at).unwrap();
    ended(&child, &unit.name);
    // The last but two ran for 200 s: it was sound, and the pauses start anew.
    for pause in [1, 2, 4, 8, 16, 32, 60, 60, 200, 1, 2] {
        let early = at + Duration::from_secs(pause.min(60)) - Duration::from_millis(1);
        at += Duration::from_secs(pause);
        if pause <= 60 {
            child.ensure_at(&unit, early).unwrap();
            assert_eq!(children(), Vec::<u32>::new(), "before {pause} s");
        }
        child.ensure_at(&unit, at).unwrap();
        assert_eq!(children().len(), 1, "after {pause} s");
        ended(&child, &unit.name);
    }
    child.stop(unit.name.clone()).unwrap();
}

/// What the keeper was started with may name a secret of the container.
#[test]
fn a_child_gets_nothing_of_the_keepers_environment() {
    let _alone = CHILDREN_TESTS.lock().unwrap();
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let file = std::env::temp_dir().join(format!("wgrest-env-{}", std::process::id()));
    let _ = fs::remove_file(&file);
    let child = Child::default();
    let unit = Unit {
        name: UnitName::Exit,
        program: "/bin/sh".into(),
        args: ["-c", "env >\"$0\"; echo done >>\"$0\""]
            .map(str::to_owned)
            .into_iter()
            .chain([file.to_str().unwrap().to_owned()])
            .collect(),
    };
    child.ensure(&unit).unwrap();
    let mut text = String::new();
    for _ in 0..100 {
        text = fs::read_to_string(&file).unwrap_or_default();
        if text.ends_with("done\n") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    child.stop(UnitName::Exit).unwrap();
    assert!(text.contains("PATH=/usr/sbin:"), "{text}");
    assert!(!text.contains("CARGO"), "{text}");
}

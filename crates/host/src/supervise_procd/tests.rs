use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use wgrest_core::code::Code;

use super::*;

/// A stand-in for `ubus` that notes what it was asked; `also` decides what it says.
struct Ubus(PathBuf);

impl Ubus {
    fn new(name: &str, also: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wgrest-procd-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let program = dir.join("ubus");
        let log = dir.join("calls").display().to_string();
        fs::write(
            &program,
            format!("#!/bin/sh\necho \"$@\" >>{log}\n{also}\n"),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        Self(dir)
    }

    fn procd(&self) -> Procd {
        Procd {
            ubus: self.0.join("ubus").display().to_string(),
        }
    }

    fn calls(&self) -> Vec<String> {
        let calls = fs::read_to_string(self.0.join("calls")).unwrap_or_default();
        calls.lines().map(str::to_owned).collect()
    }
}

impl Drop for Ubus {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unit() -> Unit {
    Unit {
        name: UnitName::Network("wg0".parse().unwrap()),
        program: "/usr/bin/fv".into(),
        args: ["run", "--iface", "wg0"].map(str::to_owned).into(),
    }
}

#[test]
fn an_engine_is_given_to_procd_which_never_gives_it_up() {
    let ubus = Ubus::new("set", "");
    ubus.procd().ensure(&unit()).unwrap();
    let [call] = &ubus.calls()[..] else {
        panic!("{:?}", ubus.calls())
    };
    let json = call.strip_prefix("call service set ").unwrap();
    let asked: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(asked["name"], "wgrest-fv-wg0");
    let instance = &asked["instances"]["instance1"];
    let command = serde_json::json!(["/usr/bin/fv", "run", "--iface", "wg0"]);
    assert_eq!(instance["command"], command);
    assert_eq!(instance["respawn"], serde_json::json!(["3600", "5", "0"]));
    assert_eq!(
        (&instance["stdout"], &instance["stderr"]),
        (&true.into(), &true.into())
    );
}

#[test]
fn what_runs_is_what_procd_says() {
    let says = |running| {
        format!("echo '{{\"wgrest-fv-wg0\":{{\"instances\":{{\"instance1\":{{\"running\":{running}}}}}}}}}'")
    };
    let name = unit().name;
    assert!(Ubus::new("up", &says(true))
        .procd()
        .running(name.clone())
        .unwrap());
    // One that waits for its next start: procd starts it again, so it is to be stopped.
    assert!(Ubus::new("down", &says(false))
        .procd()
        .running(name.clone())
        .unwrap());
    let none = Ubus::new("none", "echo '{}'");
    assert!(!none.procd().running(name.clone()).unwrap());
    // Not asked at all is not the same as not running.
    assert!(Ubus::new("broken", "exit 1").procd().running(name).is_err());
}

#[test]
fn a_stop_of_what_procd_does_not_know_is_fine() {
    let gone = Ubus::new(
        "gone",
        "case \"$3\" in delete) exit 4 ;; *) echo '{}' ;; esac",
    );
    gone.procd().stop(UnitName::Exit).unwrap();
    assert_eq!(
        gone.calls()[0],
        "call service delete {\"name\":\"wgrest-exit\"}"
    );
    let stuck = Ubus::new(
        "stuck",
        "case \"$3\" in delete) exit 1 ;; *) echo '{\"wgrest-exit\":{\"instances\":{\"instance1\":{\"running\":true}}}}' ;; esac",
    );
    assert!(stuck.procd().stop(UnitName::Exit).is_err());
}

#[test]
fn an_engine_that_is_not_there_is_named() {
    let ubus = Ubus::new("none-there", "");
    let mut without = unit();
    without.program = PathBuf::new();
    let fault = ubus.procd().ensure(&without).unwrap_err();
    assert_eq!(fault.code, Code::EngineMissing);
    assert_eq!(ubus.calls(), Vec::<String>::new());
    let refused = Ubus::new("refused", "exit 1")
        .procd()
        .ensure(&unit())
        .unwrap_err();
    assert_eq!(refused.code, Code::NotApplied);
}

#[test]
fn a_stop_of_an_engine_that_waits_for_its_next_start_deletes_it() {
    let waits = Ubus::new(
        "waits",
        "case \"$3\" in delete) ;; *) grep -q delete \"${0%ubus}calls\" && echo '{}' || \\
         echo '{\"wgrest-exit\":{\"instances\":{\"instance1\":{\"running\":false}}}}' ;; esac",
    );
    assert!(waits.procd().running(UnitName::Exit).unwrap());
    waits.procd().stop(UnitName::Exit).unwrap();
    assert!(!waits.procd().running(UnitName::Exit).unwrap());
}

// procd answers a delete at once and ends the process behind it.
#[test]
fn a_stop_is_over_when_the_engine_is_gone() {
    let slow = Ubus::new(
        "slow",
        "case \"$3\" in delete) ;; *) if [ \"$(grep -c list \"${0%ubus}calls\")\" -lt 3 ]; \
         then echo '{\"wgrest-exit\":{\"instances\":{\"instance1\":{\"running\":true}}}}'; \
         else echo '{}'; fi ;; esac",
    );
    slow.procd().stop(UnitName::Exit).unwrap();
    let asked = slow.calls().iter().filter(|c| c.contains("list")).count();
    assert_eq!(asked, 3);
}

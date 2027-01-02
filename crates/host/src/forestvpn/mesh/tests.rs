use std::sync::{Arc, Mutex};
use std::time::Duration;

use wgrest_core::code::Code;
use wgrest_core::tunnel::Now;
use wgrest_core::wire::{AppsLive, AppsState, FirewallFound};

use super::super::fake::{cmd, dir, serve, Answer, Fake};
use super::super::Client;
use super::{accepts_missing, apps_step, seen_of, AppsCall, AppsSeen, Member, Memory};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(
            "../../../../../tests/fixtures/ctl/",
            $name,
            ".json"
        ))
    };
}

fn now(seconds: u64) -> Now {
    Now {
        wall: 1_800_000_000 + seconds,
        boot: Duration::from_secs(1000 + seconds),
    }
}

/// What the mesh socket says, changeable while the test runs.
#[derive(Clone)]
struct Mesh {
    state: &'static str,
    sync: bool,
    mode: &'static str,
    exit_on: bool,
    engine: &'static str,
    table: &'static str,
    listed: bool,
    /// From 0.39 on: whether the account's devices are told what runs here.
    services: Option<&'static str>,
}

const ON: Mesh = Mesh {
    state: "admitted",
    sync: true,
    mode: "location",
    exit_on: true,
    engine: "kernel",
    table: "on",
    listed: true,
    services: None,
};

impl Mesh {
    fn reply(&self) -> String {
        serde_json::json!({"ok": true, "data": {
            "on": true, "state": self.state, "sync": self.sync, "settings_mode": self.mode,
            "exit": {"on": self.exit_on, "engine": self.engine, "table": self.table},
            "members": [{"is_self": true, "name": "attic-server", "exit_on": self.listed, "using_now": 2, "services": self.services}],
        }})
        .to_string()
    }
}

struct Rig {
    client: Client,
    mesh: Arc<Mutex<Mesh>>,
    fake: Fake,
    _ctl: Fake,
}

fn rig(name: &str, mesh: Mesh, ctl_status: &'static str) -> Rig {
    let dir = dir(name);
    let ctl = serve(&dir.join("fvpn0.ctl"), move |_| {
        Answer::Line(ctl_status.to_owned())
    });
    let mesh = Arc::new(Mutex::new(mesh));
    let shared = Arc::clone(&mesh);
    let fake = serve(&dir.join("fvpn0.mesh"), move |line| {
        let mut mesh = shared.lock().unwrap();
        match cmd(line).as_str() {
            "exit_on" => mesh.exit_on = true,
            "exit_off" => mesh.exit_on = false,
            "exits_use" => mesh.mode = "location",
            "service_edit" => mesh.services = Some("off"),
            _ => return Answer::Line(mesh.reply()),
        }
        Answer::Line(r#"{"ok":true,"data":null}"#.to_owned())
    });
    let mut client = Client::new(&ctl.path);
    client.proc = dir.clone();
    client.wait = Some(Duration::from_secs(2));
    Rig {
        client,
        mesh,
        fake,
        _ctl: ctl,
    }
}

const LINKED: &str = fixture!("status-linked.from-source");

impl Rig {
    fn tick(&self, seconds: u64) -> AppsLive {
        self.client.apps_tick(true, &[], now(seconds))
    }
    /// The requests other than `status`.
    fn sent(&self) -> Vec<String> {
        self.fake
            .asked()
            .iter()
            .map(|l| cmd(l))
            .filter(|c| c != "status")
            .collect()
    }
    fn set(&self, change: impl FnOnce(&mut Mesh)) {
        change(&mut self.mesh.lock().unwrap());
    }
}

fn words(live: &AppsLive) -> (AppsState, Option<Code>) {
    (live.state, live.reason)
}

#[test]
fn on_with_the_devices_that_use_it() {
    let rig = rig("on", ON, LINKED);
    let live = rig.tick(0);
    assert_eq!(
        (live.state, live.using, live.name.as_deref()),
        (AppsState::On, 2, Some("attic-server"))
    );
    assert_eq!((live.reason, live.since), (None, None));
    assert_eq!(rig.sent(), Vec::<String>::new());
    assert_eq!(rig.client.apps_status(now(1)).state, AppsState::On);
}

#[test]
fn the_written_reply_is_read() {
    let reply: serde_json::Value =
        serde_json::from_str(fixture!("mesh_admitted.from-source")).unwrap();
    let seen = seen_of(&reply["data"]);
    assert_eq!((seen.state, seen.using), (Member::Admitted, 2));
    assert_eq!(seen.name.as_deref(), Some("attic-server"));
    assert!(seen.sync && seen.exit_on && seen.table_on && seen.listed && !seen.exit_mode);
}

#[test]
fn connecting_for_a_minute_is_no_answer_with_its_beginning() {
    for (name, mesh) in [
        ("off", Mesh { state: "off", ..ON }),
        (
            "connecting",
            Mesh {
                state: "connecting",
                ..ON
            },
        ),
        ("unsynced", Mesh { sync: false, ..ON }),
        (
            "word",
            Mesh {
                state: "dreaming",
                ..ON
            },
        ),
    ] {
        let rig = rig(name, mesh, LINKED);
        assert_eq!(words(&rig.tick(0)), (AppsState::Connecting, None), "{name}");
        assert_eq!(
            words(&rig.tick(59)),
            (AppsState::Connecting, None),
            "{name}"
        );
        let late = rig.tick(60);
        assert_eq!(
            (late.state, late.since),
            (AppsState::NoAnswer, Some(1_800_000_000)),
            "{name}"
        );
    }
    let client = Client::new(dir("nosocket").join("fvpn0.ctl"));
    assert_eq!(
        client.apps_tick(true, &[], now(0)).state,
        AppsState::Connecting
    );
    assert_eq!(
        client.apps_tick(true, &[], now(61)).state,
        AppsState::NoAnswer
    );
}

#[test]
fn waiting_refused_and_unlinked() {
    let waiting = rig(
        "pending",
        Mesh {
            state: "pending",
            listed: false,
            ..ON
        },
        LINKED,
    );
    assert_eq!(words(&waiting.tick(0)), (AppsState::Waiting, None));
    let refused = rig(
        "refused",
        Mesh {
            state: "refused",
            ..ON
        },
        LINKED,
    );
    assert_eq!(
        words(&refused.tick(0)),
        (AppsState::Refused, Some(Code::RefusedInApp))
    );
    let removed = rig(
        "removed",
        Mesh {
            state: "removed",
            exit_on: false,
            ..ON
        },
        LINKED,
    );
    assert_eq!(words(&removed.tick(0)), (AppsState::Unlinked, None));
    let unlinked = rig("unlinked", ON, fixture!("status-connected"));
    assert_eq!(words(&unlinked.tick(0)), (AppsState::Unlinked, None));
    // Before it has reached ForestVPN once, the engine does not know its account.
    let starting = rig(
        "starting",
        Mesh { state: "off", ..ON },
        fixture!("status-waiting_network.from-source"),
    );
    assert_eq!(words(&starting.tick(0)), (AppsState::Connecting, None));
    // Nothing is switched by itself.
    assert_eq!(removed.sent(), Vec::<String>::new());
    assert_eq!(refused.sent(), Vec::<String>::new());
}

#[test]
fn an_exit_that_is_off_is_switched_on_once_and_a_chosen_own_exit_taken_back() {
    let rig = rig(
        "step",
        Mesh {
            exit_on: false,
            mode: "exit",
            ..ON
        },
        LINKED,
    );
    rig.tick(0);
    assert_eq!(rig.sent(), ["exits_use", "exit_on"]);
    assert_eq!(rig.tick(1).state, AppsState::On);
    assert_eq!(rig.sent(), ["exits_use", "exit_on"]);
}

#[test]
fn a_full_account_is_said_after_half_a_minute_and_asked_again_every_five() {
    let rig = rig(
        "limit",
        Mesh {
            listed: false,
            ..ON
        },
        LINKED,
    );
    assert_eq!(rig.tick(0).state, AppsState::Connecting);
    assert_eq!(
        words(&rig.tick(30)),
        (AppsState::Refused, Some(Code::ExitLimit))
    );
    assert_eq!(rig.sent(), ["exit_on"]);
    rig.tick(31);
    rig.tick(329);
    assert_eq!(rig.sent(), ["exit_on"]);
    rig.tick(330);
    assert_eq!(rig.sent(), ["exit_on", "exit_on"]);
}

#[test]
fn an_engine_that_would_send_as_the_server_itself_is_switched_off() {
    let rig = rig(
        "netstack",
        Mesh {
            engine: "netstack",
            ..ON
        },
        LINKED,
    );
    assert_eq!(
        words(&rig.tick(0)),
        (AppsState::Refused, Some(Code::NotPossibleHere))
    );
    rig.set(|m| m.engine = "kernel");
    assert_eq!(
        words(&rig.tick(1)),
        (AppsState::Refused, Some(Code::NotPossibleHere))
    );
    assert_eq!(rig.sent(), ["exit_off"]);
}

#[test]
fn settings_the_system_rejects_are_not_possible_here_after_half_a_minute() {
    let rig = rig(
        "table",
        Mesh {
            table: "ne.settings_rejected",
            ..ON
        },
        LINKED,
    );
    assert_eq!(rig.tick(0).state, AppsState::Connecting);
    assert_eq!(
        words(&rig.tick(30)),
        (AppsState::Refused, Some(Code::NotPossibleHere))
    );
    assert_eq!(rig.sent(), Vec::<String>::new());
}

#[test]
fn switching_off_sends_exit_off_and_forgets() {
    let rig = rig("off-switch", ON, LINKED);
    rig.tick(0);
    rig.client.apps_tick(false, &[], now(1));
    rig.client.apps_tick(false, &[], now(2));
    assert_eq!(rig.sent(), ["exit_off"]);
}

/// The guard drops what an app device sends to the server itself, so a list of what it could open
/// here would only mislead.
#[test]
fn the_list_of_what_runs_here_is_switched_off_once() {
    for says in ["listed", "none", "unreadable", "unknown"] {
        let rig = rig(
            says,
            Mesh {
                services: Some(says),
                ..ON
            },
            LINKED,
        );
        assert_eq!(rig.tick(0).state, AppsState::On);
        rig.tick(1);
        assert_eq!(rig.sent(), ["service_edit"], "{says}");
    }
    let off = Mesh {
        services: Some("off"),
        ..ON
    };
    for (name, mesh) in [("told-off", off), ("before-0.39", ON)] {
        let rig = rig(name, mesh, LINKED);
        rig.tick(0);
        assert_eq!(rig.sent(), Vec::<String>::new(), "{name}");
    }
}

#[test]
fn only_the_five_requests_are_ever_written() {
    let rig = rig(
        "five",
        Mesh {
            exit_on: false,
            mode: "exit",
            services: Some("listed"),
            ..ON
        },
        LINKED,
    );
    rig.tick(0);
    rig.client.apps_tick(false, &[], now(1));
    let allowed = [
        r#"{"cmd":"status"}"#,
        r#"{"cmd":"exit_on","engine":"kernel"}"#,
        r#"{"cmd":"exit_off"}"#,
        r#"{"cmd":"exits_use","target":"fleet"}"#,
        r#"{"cmd":"service_edit","edit":{"op":"off"}}"#,
    ];
    let asked = rig.fake.asked();
    for line in &asked {
        assert!(allowed.contains(&line.as_str()), "{line}");
    }
    for line in allowed {
        assert!(asked.iter().any(|a| a == line), "{line} was never sent");
    }
}

/// Every request is due at most once: applied to what was seen, it is not asked again.
#[test]
fn a_step_repeated_on_its_own_result_gives_none() {
    let members = [
        Member::Off,
        Member::Connecting,
        Member::Pending,
        Member::Admitted,
        Member::Refused,
        Member::Removed,
    ];
    for state in members {
        for bits in 0..256u32 {
            let bit = |n: u32| bits & (1 << n) != 0;
            let mut seen = AppsSeen {
                reached: bit(0),
                state,
                exit_on: bit(1),
                netstack: bit(2),
                exit_mode: bit(3),
                again: bit(4),
                repair: bit(5),
                tells: bit(7),
                ..AppsSeen::default()
            };
            let wanted = bit(6);
            let mut calls = Vec::new();
            while let Some(call) = apps_step(&seen, wanted) {
                assert!(wanted || call == AppsCall::ExitOff, "{seen:?}");
                assert!(calls.len() < 5, "{seen:?} {calls:?}");
                calls.push(call);
                seen.apply(call);
            }
        }
    }
}

#[test]
fn nothing_about_the_other_devices_is_kept() {
    let others: Vec<_> = (0..10)
        .map(|n| {
            serde_json::json!({"is_self": false, "member_id": format!("m-secret-{n}"), "name": format!("Secret phone {n}"),
                "mesh_addr": format!("100.80.7.{n}"), "dns_name": "secret.example", "exit_on": true, "using_now": 9})
        })
        .collect();
    let mut members = vec![
        serde_json::json!({"is_self": true, "name": "attic-server", "exit_on": true, "using_now": 1,
        "member_id": "m-self", "mesh_addr": "100.80.0.9"}),
    ];
    members.extend(others);
    let reply = serde_json::json!({"ok": true, "data": {"state": "admitted", "sync": true,
        "exit": {"on": true, "engine": "kernel", "table": "on"}, "members": members,
        "pending": [{"name": "Secret phone p"}]}})
    .to_string();
    let dir = dir("others");
    let _ctl = serve(&dir.join("fvpn0.ctl"), |_| Answer::Line(LINKED.to_owned()));
    let _mesh = serve(&dir.join("fvpn0.mesh"), move |_| {
        Answer::Line(reply.clone())
    });
    let client = Client::new(dir.join("fvpn0.ctl"));
    let live = client.apps_tick(true, &[], now(0));
    assert_eq!((live.state, live.using), (AppsState::On, 1));
    let kept = format!(
        "{live:?} {client:?} {:?} {}",
        client.apps_seen(),
        serde_json::to_string(&live).unwrap()
    );
    for word in ["ecret", "100.80", "m-self"] {
        assert!(!kept.contains(word), "{kept}");
    }
}

/// Each repair switches the exit off and on for every app device, so one that never holds is not
/// tried every ten seconds for ever.
#[test]
fn accepts_that_never_stay_are_put_back_less_and_less_often() {
    let mut memory = Memory::default();
    let mut repairs = |from: u64, to: u64, missing: bool| -> Vec<u64> {
        let all = (from..to).step_by(2);
        all.filter(|at| {
            let due = memory.repair(now(*at), || missing);
            if due {
                memory.repaired = Some(now(*at).boot);
            }
            due
        })
        .collect()
    };
    let first = repairs(0, 1000, true);
    assert_eq!(first, [0, 10, 30, 70, 150, 310, 610, 910]);
    // Once they have stayed for a while, the next loss is met at once.
    assert_eq!(repairs(1000, 1010, false), [0; 0]);
    assert_eq!(repairs(1010, 1030, true), [1010, 1020]);
}

fn run(args: &str) -> String {
    let mut words = args.split(' ');
    let out = std::process::Command::new(words.next().unwrap())
        .args(words)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args}");
    String::from_utf8(out.stdout).unwrap()
}

/// Where a FORWARD that lets everything pass needs no accept, `fv` puts none, so there is nothing
/// to repair: else its exit would be switched off and on once a minute for ever.
#[test]
#[ignore = "needs a throwaway network namespace: tests/netns/exits.sh"]
fn netns_accepts_are_missing_only_where_the_engine_puts_them() {
    assert!(
        std::env::var_os("WGREST_ISOLATED").is_some(),
        "only in the test's namespace"
    );
    let missing = || accepts_missing(&[FirewallFound::Ufw]);
    assert!(!missing(), "an open FORWARD");
    for tables in ["iptables", "ip6tables"] {
        run(&format!("{tables} -P FORWARD DROP"));
        assert!(missing(), "{tables} drops");
        assert!(!accepts_missing(&[]), "no other firewall was found");
        // One of another program of the same maker is not ours.
        run(&format!(
            "{tables} -A FORWARD -i fvpn7 -m comment --comment fvpn_exitnat -j ACCEPT"
        ));
        assert!(missing(), "{tables} has another's");
        run(&format!(
            "{tables} -A FORWARD -i fvpn0 -m comment --comment fvpn_exitnat -j ACCEPT"
        ));
        assert!(!missing(), "{tables} has it");
    }
    // An owner's rule in nftables' own words hides Docker's chain from iptables. Nobody knows then
    // whether the engine's accept is gone: to switch it off and on for that would never end.
    run("iptables -F FORWARD");
    run("iptables -N DOCKER-USER");
    assert!(missing(), "Docker's chain has none");
    run(
        "nft add rule ip filter DOCKER-USER ct state vmap { established : accept, invalid : drop }",
    );
    assert!(!missing(), "a chain that cannot be read");
    run("nft flush chain ip filter DOCKER-USER");
    run("iptables -X DOCKER-USER");
    for tables in ["iptables", "ip6tables"] {
        run(&format!("{tables} -P FORWARD ACCEPT"));
        run(&format!("{tables} -F FORWARD"));
    }
}

/// Run by `tests/netns/exits.sh` in a namespace of its own, as root, with real iptables and the
/// namespace's own forwarding setting.
#[test]
#[ignore = "needs a throwaway network namespace: tests/netns/exits.sh"]
fn netns_accepts_that_were_deleted_are_back_within_one_run_and_forwarding_stays_on() {
    assert!(
        std::env::var_os("WGREST_ISOLATED").is_some(),
        "only in the test's namespace"
    );
    let forwarding = "/proc/sys/net/ipv4/ip_forward";
    for tables in ["iptables", "ip6tables"] {
        run(&format!("{tables} -N DOCKER-USER"));
    }
    std::fs::write(forwarding, "1").unwrap();

    // Stands in for fv: `exit on` puts its accepts, `exit off` takes them and turns
    // forwarding off, as fv does when it was the one that turned it on.
    let dir = dir("repair");
    let _ctl = serve(&dir.join("fvpn0.ctl"), |_| Answer::Line(LINKED.to_owned()));
    let accept = "DOCKER-USER -i fvpn0 -m comment --comment fvpn_exitnat -j ACCEPT";
    let fake = serve(&dir.join("fvpn0.mesh"), move |line| {
        match cmd(line).as_str() {
            "exit_on" => {
                for tables in ["iptables", "ip6tables"] {
                    run(&format!("{tables} -A {accept}"));
                }
            }
            "exit_off" => {
                for tables in ["iptables", "ip6tables"] {
                    run(&format!("{tables} -F DOCKER-USER"));
                }
                std::fs::write(forwarding, "0").unwrap();
            }
            _ => return Answer::Line(ON.reply()),
        }
        Answer::Line(r#"{"ok":true}"#.to_owned())
    });
    for tables in ["iptables", "ip6tables"] {
        run(&format!("{tables} -A {accept}"));
    }
    let client = Client::new(dir.join("fvpn0.ctl"));
    let found = [FirewallFound::Docker { ipv6: true }];
    let sent = || {
        fake.asked()
            .iter()
            .map(|l| cmd(l))
            .filter(|c| c != "status")
            .collect::<Vec<_>>()
    };
    client.apps_tick(true, &found, now(0));
    assert_eq!(sent(), Vec::<String>::new(), "they stand");

    run("ip6tables -F DOCKER-USER");
    client.apps_tick(true, &found, now(1));
    assert_eq!(sent(), ["exit_off", "exit_on"]);
    assert!(run("ip6tables -S DOCKER-USER").contains("fvpn_exitnat"));
    assert_eq!(std::fs::read_to_string(forwarding).unwrap().trim(), "1");

    // Again within a minute, as when Docker is started twice; but not at every look.
    run("iptables -F DOCKER-USER");
    client.apps_tick(true, &found, now(5));
    assert_eq!(sent().len(), 2);
    client.apps_tick(true, &found, now(11));
    assert_eq!(sent().len(), 4);

    // The same rules with our tag carry the app devices as well: to switch the exit off and on
    // would only cut them.
    for tables in ["iptables", "ip6tables"] {
        run(&format!("{tables} -F DOCKER-USER"));
        run(&format!(
            "{tables} -I DOCKER-USER -i fvpn0 -o eth0 -m comment --comment wgrest -j ACCEPT"
        ));
    }
    client.apps_tick(true, &found, now(90));
    assert_eq!(sent().len(), 4);
}

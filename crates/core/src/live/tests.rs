use std::time::Duration;

use super::*;
use crate::conf::tests::{bundle, key, wg0};
use crate::model::{Exit, ExitId, ExitRef, State, WhenDown};
use crate::tunnel::{Now, Peer, PublicKey, Seen, SeenPeer};
use crate::wire::{
    AppsLive, AppsState, DeviceState, EngineReading, EngineState, ExitReading, ExitState,
    ExitStatus, Fault, Kind, Probe, Readings, Standing, Tier, Traffic,
};

pub(crate) const NOW: Now = Now {
    wall: 1_800_000_000,
    boot: Duration::from_secs(100),
};

fn public(n: u8) -> PublicKey {
    key(n).try_into().unwrap()
}

/// Devices with keys 3 and 4, the second on the ForestVPN exit.
pub(crate) fn state() -> State {
    let wg = format!(
        "{}\n[Peer]\n# Name = phone\nPublicKey = {}\nAllowedIPs = 10.86.12.2/32\n\
         \n[Peer]\n# Name = tv\n# Exit = forestvpn\nPublicKey = {}\nAllowedIPs = 10.86.12.3/32\n",
        wg0(),
        key(3),
        key(4)
    );
    let (mut state, broken) = crate::conf::state(&bundle(&[("wireguard/wg0.conf", &wg)]));
    assert!(broken.is_empty());
    state.exits.push(Exit::ForestVpn {
        location: "smart".parse().unwrap(),
        when_down: WhenDown::Block,
    });
    state
}

/// Both devices shook hands `ago` seconds ago and the exit answers.
pub(crate) fn readings(ago: Option<u64>) -> Readings {
    let peers = [3, 4]
        .map(|n| SeenPeer {
            peer: Peer {
                key: public(n),
                shared: None,
                allowed: vec![],
                endpoint: Some("203.0.113.9:1000".parse().unwrap()),
                keepalive: 0,
            },
            handshake: ago.map(|a| NOW.wall - a),
            rx: 1,
            tx: 1,
            quantum: Some(n == 4),
        })
        .to_vec();
    let mut readings = Readings::default();
    readings.engines.insert(
        "wg0".parse().unwrap(),
        EngineReading {
            seen: Some(Seen {
                key: public(1),
                port: 51820,
                policy: None,
                peers,
            }),
            age: Duration::from_secs(1),
        },
    );
    readings.exits.insert(
        ExitId::ForestVpn,
        ExitReading {
            answered: Some(Probe {
                at: NOW.wall - 5,
                took: Some(Duration::from_millis(20)),
            }),
            misses: 0,
            silent_since: None,
            status: None,
            fallen: false,
        },
    );
    readings.traffic.insert(
        public(3),
        Traffic {
            down: 5,
            up: 6,
            day: 7,
            heard: Some(NOW.wall),
            from: None,
        },
    );
    readings
}

fn standing(step: Step, code: Code, network: Option<&str>) -> Standing {
    Standing {
        fault: Fault {
            step,
            network: network.map(|n| n.parse().unwrap()),
            code,
            values: Values::new(),
            kind: Kind::NotReady,
        },
        since: 9,
        retry_at: Some(10),
    }
}

fn states(state: &State, readings: &Readings) -> [DeviceState; 2] {
    let live = live(state, readings, NOW);
    let of = |i: usize| live.devices[&state.networks[0].devices[i].id].state.clone();
    [of(0), of(1)]
}

fn no_internet(reason: Code) -> DeviceState {
    DeviceState::NoInternet {
        reason,
        values: Values::new(),
    }
}

use DeviceState::{LastSeen, NeverConnected, Online};

#[test]
fn the_handshake_decides_without_a_fault() {
    let state = state();
    for (ago, expected) in [
        (Some(0), Online),
        (Some(179), Online),
        (Some(180), LastSeen),
        (None, NeverConnected),
    ] {
        assert_eq!(states(&state, &readings(ago)), [expected.clone(), expected]);
    }
    assert_eq!(
        states(&state, &Readings::default()),
        [NeverConnected, NeverConnected]
    );
    let live = live(&state, &readings(Some(1)), NOW);
    let phone = &live.devices[&state.networks[0].devices[0].id];
    assert_eq!((phone.down, phone.up, phone.day), (5, 6, 7));
    assert_eq!(phone.from, Some("203.0.113.9".parse().unwrap()));
    assert_eq!(phone.handshake, Some(NOW.wall - 1));
    assert!(!phone.quantum && live.devices[&state.networks[0].devices[1].id].quantum);
    assert_eq!(live.at, NOW.wall);
    let later = super::live(&state, &readings(Some(500)), NOW);
    assert_eq!(later.devices[&state.networks[0].devices[0].id].from, None);
}

#[test]
fn a_server_fault_takes_online_away_and_a_sleeping_phone_stays_grey() {
    let state = state();
    for (step, code) in [
        (Step::Guard, Code::NatMissing),
        (Step::Forwarding, Code::ForwardingOff),
        (Step::OtherFirewalls, Code::DroppedBy),
        (Step::Devices, Code::NotApplied),
        (Step::Routes, Code::NotReady),
    ] {
        let mut r = readings(Some(1));
        r.faults.push(standing(step, code, None));
        assert_eq!(states(&state, &r), [no_internet(code), no_internet(code)]);
        let mut r = readings(Some(900));
        r.faults.push(standing(step, code, None));
        assert_eq!(states(&state, &r), [LastSeen, LastSeen]);
    }
    // The engine itself: no handshake can come, so the word is the reason.
    for code in [Code::EngineStopped, Code::ModuleMissing] {
        let mut r = readings(None);
        r.faults.push(standing(Step::Link, code, Some("wg0")));
        assert_eq!(states(&state, &r), [no_internet(code), no_internet(code)]);
    }
    for step in [Step::Save, Step::Listen, Step::Clock, Step::Exit] {
        let mut r = readings(Some(1));
        r.faults.push(standing(step, Code::DiskFull, None));
        assert_eq!(states(&state, &r), [Online, Online], "{step:?}");
    }
    let mut r = readings(Some(1));
    r.faults
        .push(standing(Step::Link, Code::PortTaken, Some("wg9")));
    assert_eq!(states(&state, &r), [Online, Online]);
    let mut r = readings(Some(1));
    r.offline = true;
    let offline = no_internet(Code::ServerOffline);
    assert_eq!(states(&state, &r), [offline.clone(), offline]);
    let got = live(
        &state,
        &{
            let mut r = readings(Some(1));
            r.faults.push(standing(Step::Save, Code::DiskFull, None));
            r
        },
        NOW,
    );
    assert_eq!(
        (
            got.faults[0].code,
            got.faults[0].since,
            got.faults[0].retry_at
        ),
        (Code::DiskFull, 9, Some(10))
    );
}

#[test]
fn an_exit_that_is_not_open_is_the_reason() {
    let state = state();
    let run = |edit: &dyn Fn(&mut ExitReading), state: &State| {
        let mut r = readings(Some(1));
        edit(r.exits.get_mut(&ExitId::ForestVpn).unwrap());
        let [phone, tv] = states(state, &r);
        assert_eq!(phone, Online);
        (live(state, &r, NOW).exits[&ExitId::ForestVpn].clone(), tv)
    };
    assert_eq!(
        run(&|_| (), &state),
        (
            ExitState::Open {
                since: NOW.wall - 5
            },
            Online
        )
    );
    assert_eq!(
        run(&|e| e.answered = None, &state),
        (ExitState::Connecting, no_internet(Code::ExitConnecting))
    );
    let silent = |e: &mut ExitReading| {
        e.misses = 3;
        e.silent_since = Some(50);
    };
    assert_eq!(
        run(&silent, &state),
        (
            ExitState::NoAnswer { since: 50 },
            DeviceState::NoInternet {
                reason: Code::ExitNoAnswer,
                // The row says which exit.
                values: [("name".to_owned(), Value::Text("ForestVPN".into()))].into(),
            }
        )
    );
    let mut direct = state.clone();
    direct.exits = vec![Exit::ForestVpn {
        location: "smart".parse().unwrap(),
        when_down: WhenDown::Direct,
    }];
    assert_eq!(run(&silent, &direct).1, Online);
    // Down between two starts: what it answered before says nothing of now.
    let down = |e: &mut ExitReading| {
        e.status = Some(ExitStatus {
            state: EngineState::NotRunning,
            reason: None,
            until: None,
            tier: None,
            location: None,
            city: None,
            linked: false,
            refused_change: None,
        });
    };
    assert_eq!(
        run(&down, &state),
        (ExitState::Connecting, no_internet(Code::ExitConnecting))
    );
    let gone = |e: &mut ExitReading| {
        down(e);
        silent(e);
    };
    assert_eq!(run(&gone, &state).0, ExitState::NoAnswer { since: 50 });
    // A device that was moved past the exit leaves directly while the engine starts again.
    let moved = |e: &mut ExitReading| {
        down(e);
        e.fallen = true;
    };
    assert_eq!(run(&moved, &direct), (ExitState::Connecting, Online));
    assert_eq!(run(&moved, &state).1, no_internet(Code::ExitConnecting));
    let refused = |reason: &'static str| {
        move |e: &mut ExitReading| {
            e.status = Some(ExitStatus {
                refused_change: None,
                state: EngineState::StoppedRefused,
                reason: Some(reason.into()),
                until: Some(77),
                tier: Some(Tier::Free),
                location: None,
                city: None,
                linked: false,
            });
        }
    };
    let (exit, tv) = run(&refused("cp.quota_exceeded"), &state);
    assert_eq!(exit, ExitState::UsedUp { until: Some(77) });
    let mut values = Values::new();
    values.insert("until".into(), Value::Number(77));
    assert_eq!(
        tv,
        DeviceState::NoInternet {
            reason: Code::FreeUsedUp,
            values
        }
    );
    let (exit, _) = run(&refused("cp.other"), &state);
    assert_eq!(
        exit,
        ExitState::Refused {
            code: "cp.other".into(),
            until: Some(77)
        }
    );
    // An exit that is not there lets nothing out.
    let mut gone = state.clone();
    gone.exits.clear();
    assert_eq!(
        states(&gone, &readings(Some(1)))[1],
        no_internet(Code::ExitNoAnswer)
    );
    // Unused: off.
    let mut unused = state.clone();
    unused.networks[0].devices[1].exit = ExitRef::Direct;
    assert_eq!(
        live(&unused, &readings(Some(1)), NOW).exits[&ExitId::ForestVpn],
        ExitState::Off
    );
}

#[test]
fn paused_ended_waiting_and_fvpnq() {
    let mut state = state();
    let devices = &mut state.networks[0].devices;
    devices[0].ends = Some(NOW.wall);
    let crate::model::Admission::Active(k) = devices[1].admission.clone() else {
        panic!()
    };
    devices[1].admission = crate::model::Admission::Paused { key: k, since: 1 };
    assert_eq!(
        states(&state, &readings(Some(1))),
        [DeviceState::Ended, DeviceState::Paused]
    );
    // With an unsure clock nothing is ended.
    let mut r = readings(Some(1));
    r.faults
        .push(standing(Step::Clock, Code::ClockUnsure, None));
    assert_eq!(states(&state, &r)[0], Online);
    state.networks[0].devices[0].admission = crate::model::Admission::Waiting(None);
    assert_eq!(states(&state, &readings(Some(1)))[0], NeverConnected);

    let mut state = super::tests::state();
    state.networks[0].engine = crate::model::EngineKind::Fvpnq;
    let mut r = readings(Some(10));
    // Heard after the handshake: online. Never heard: the handshake proves nothing.
    assert_eq!(states(&state, &r), [Online, LastSeen]);
    r.traffic.get_mut(&public(3)).unwrap().heard = Some(NOW.wall - 11);
    assert_eq!(states(&state, &r)[0], LastSeen);
}

#[test]
fn what_is_only_passed_on() {
    let state = state();
    let mut r = readings(Some(1));
    let apps = AppsLive {
        state: AppsState::On,
        reason: None,
        using: 2,
        since: None,
        name: None,
    };
    r.apps = Some(apps.clone());
    r.arrived.insert("wg0".parse().unwrap(), 3);
    r.forestvpn = Some(ExitStatus {
        refused_change: None,
        state: EngineState::Connected,
        reason: None,
        until: None,
        tier: Some(Tier::Premium),
        location: None,
        city: Some("Riga".into()),
        linked: true,
    });
    let mut marked = state.clone();
    marked.networks[0].devices[0].old_address = Some(crate::model::OldAddress {
        address: "a:1".into(),
        since: 1,
    });
    let got = live(&marked, &r, NOW);
    assert_eq!(got.apps, Some(apps));
    assert_eq!(got.arrived, r.arrived);
    assert_eq!(got.forestvpn.unwrap().city.as_deref(), Some("Riga"));
    assert_eq!(got.old_address, [state.networks[0].devices[0].id.clone()]);
    // The apps change the state of no WireGuard device.
    for app in [AppsState::Refused, AppsState::NoAnswer, AppsState::Unlinked] {
        r.apps.as_mut().unwrap().state = app;
        assert_eq!(states(&state, &r), [Online, Online]);
    }
}

#[test]
fn what_only_warns_takes_nobody_offline() {
    let state = state();
    for (step, code) in [
        (Step::Routes, Code::RouteLeftOut),
        (Step::OtherFirewalls, Code::NoPackets),
        (Step::Link, Code::NoPublicAddress),
    ] {
        let mut r = readings(Some(1));
        r.faults.push(standing(step, code, Some("wg0")));
        assert_eq!(states(&state, &r), [Online, Online], "{code:?}");
    }
}

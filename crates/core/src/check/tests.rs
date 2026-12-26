use super::*;
use crate::live::tests::{readings, state, NOW};
use crate::model::{ExitId, ExitRef};
use crate::wire::{
    AppsLive, AppsState, CheckName as N, CheckResult as R, Fault, Kind, Standing, Step,
};

fn names(steps: &[CheckStep]) -> Vec<N> {
    steps.iter().map(|s| s.step).collect()
}

fn result(steps: &[CheckStep], name: N) -> R {
    steps
        .iter()
        .find(|s| s.step == name)
        .unwrap()
        .result
        .clone()
}

fn fine() -> R {
    R::Fine {
        values: Values::new(),
    }
}

fn fault(step: Step, code: Code) -> Standing {
    Standing {
        fault: Fault {
            step,
            network: None,
            code,
            values: Values::new(),
            kind: Kind::NotReady,
        },
        since: 1,
        retry_at: None,
    }
}

#[test]
fn what_readings_tell_and_never_more() {
    let state = state();
    let mut r = readings(Some(1));
    r.arrived.insert("wg0".parse().unwrap(), NOW.wall - 2);
    let steps = steps(&state, &r, None, NOW);
    assert_eq!(
        names(&steps),
        [
            N::Engine,
            N::Port,
            N::Forwarding,
            N::OtherFirewalls,
            N::Nat,
            N::AddressClash,
            N::Exit,
            N::Dns,
            N::LargePackets,
            N::Exit,
            N::Dns,
            N::LargePackets,
            N::Clock
        ]
    );
    for name in [
        N::Engine,
        N::Forwarding,
        N::OtherFirewalls,
        N::Nat,
        N::Clock,
    ] {
        assert_eq!(result(&steps, name), fine(), "{name:?}");
    }
    assert!(matches!(result(&steps, N::Port), R::Fine { .. }));
    assert_eq!(result(&steps, N::Dns), R::NotTested);
    assert_eq!(steps[6].exit, Some(ExitRef::Direct));
    assert_eq!(steps[9].exit, Some(ExitRef::Via(ExitId::ForestVpn)));
    assert!(matches!(steps[9].result, R::Fine { .. }));
    // Nothing read, nothing fine.
    let none = super::steps(&state, &Readings::default(), None, NOW);
    assert!(
        none.iter().all(|s| !matches!(s.result, R::Fine { .. })),
        "{none:?}"
    );
}

#[test]
fn a_broken_server_step_cuts_the_rest() {
    let state = state();
    let mut r = readings(Some(1));
    r.faults.push(fault(Step::Forwarding, Code::ForwardingOff));
    let steps = steps(&state, &r, None, NOW);
    assert_eq!(
        result(&steps, N::Forwarding),
        R::Broken {
            code: Code::ForwardingOff,
            values: Values::new()
        }
    );
    assert!(
        steps.iter().skip(3).all(|s| s.result == R::NotReached),
        "{steps:?}"
    );
    let mut r = readings(Some(1));
    r.faults.push(fault(Step::Link, Code::EngineStopped));
    let got = super::steps(&state, &r, None, NOW);
    assert!(matches!(
        result(&got, N::Engine),
        R::Broken {
            code: Code::EngineStopped,
            ..
        }
    ));
    assert_eq!(result(&got, N::Port), R::NotReached);
    // Nothing has ever arrived: the port step says so.
    let got = super::steps(&state, &readings(None), None, NOW);
    assert!(matches!(
        result(&got, N::Port),
        R::Broken {
            code: Code::NoPackets,
            ..
        }
    ));
}

#[test]
fn the_device_the_exit_the_clock_and_the_apps() {
    let state = state();
    let tv = state.networks[0].devices[1].id.clone();
    let mut r = readings(Some(48));
    r.exits.get_mut(&ExitId::ForestVpn).unwrap().misses = 3;
    r.faults.push(fault(Step::Clock, Code::ClockUnsure));
    r.apps = Some(AppsLive {
        state: AppsState::Refused,
        reason: Some(Code::ExitLimit),
        using: 0,
        since: None,
        name: None,
    });
    let steps = steps(&state, &r, Some(&tv), NOW);
    assert_eq!(steps[0].step, N::Device);
    let mut ago = Values::new();
    ago.insert("ago".into(), Value::Number(48));
    assert_eq!(steps[0].result, R::Fine { values: ago });
    // Only that device's exit is shown; a failing exit cuts only itself.
    assert_eq!(steps.iter().filter(|s| s.step == N::Exit).count(), 1);
    assert!(matches!(
        result(&steps, N::Exit),
        R::Broken {
            code: Code::ExitNoAnswer,
            ..
        }
    ));
    assert!(matches!(
        result(&steps, N::Clock),
        R::Warn {
            code: Code::ClockUnsure,
            ..
        }
    ));
    assert!(matches!(
        result(&steps, N::Apps),
        R::Warn {
            code: Code::ExitLimit,
            ..
        }
    ));
    // What the page's sentence shows: since when, and how many use it.
    let values = match result(&steps, N::Exit) {
        R::Broken { values, .. } => values,
        _ => Values::new(),
    };
    assert_eq!(values.get("since"), Some(&Value::Number(NOW.wall)));
    assert_eq!(values.get("devices"), Some(&Value::Number(1)));
    r.apps.as_mut().unwrap().state = AppsState::On;
    assert_eq!(
        result(&super::steps(&state, &r, None, NOW), N::Apps),
        fine()
    );
    let silent = super::steps(&state, &readings(None), Some(&tv), NOW);
    assert!(matches!(
        silent[0].result,
        R::Warn {
            code: Code::NoPackets,
            ..
        }
    ));
}

#[test]
fn a_missing_nat_rule_cuts_and_shared_addresses_do_not() {
    let state = state();
    let mut r = readings(Some(1));
    r.faults.push(fault(Step::Guard, Code::NatMissing));
    let got = steps(&state, &r, None, NOW);
    assert!(matches!(result(&got, N::Nat), R::Broken { .. }));
    assert_eq!(result(&got, N::Exit), R::NotReached);
    let mut r = readings(Some(1));
    r.faults.push(fault(Step::Address, Code::AddressClash));
    let got = steps(&state, &r, None, NOW);
    assert!(matches!(result(&got, N::AddressClash), R::Warn { .. }));
    assert_eq!(result(&got, N::Exit), R::NotTested);
}

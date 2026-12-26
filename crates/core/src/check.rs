//! Readings to the steps of the check, as far as they can tell without sending anything.
//! What cannot be known is never fine.

use std::time::Duration;

use crate::code::{Code, Value, Values};
use crate::live::{exit_state, live};
use crate::model::{Admission, DeviceId, ExitId, ExitRef, State};
use crate::tunnel::Now;
use crate::wire::{AppsState, CheckName, CheckResult, CheckStep, ExitState, Fault, Readings, Step};

/// An engine's answer older than this says nothing any more.
const STALE: Duration = Duration::from_secs(30);

fn number(name: &str, value: u64) -> (String, Value) {
    (name.to_owned(), Value::Number(value))
}

/// The step that a fault belongs to.
fn step_of(fault: &Fault) -> Option<CheckName> {
    Some(match (fault.code, fault.step) {
        (Code::PortTaken | Code::NoPackets | Code::NoPublicAddress, _) => CheckName::Port,
        (Code::AddressClash | Code::RouteLeftOut, _) => CheckName::AddressClash,
        (_, Step::Link | Step::Address | Step::Devices) => CheckName::Engine,
        (_, Step::Forwarding) => CheckName::Forwarding,
        (_, Step::OtherFirewalls) => CheckName::OtherFirewalls,
        (_, Step::Guard | Step::Policy) => CheckName::Nat,
        (_, Step::Clock) => CheckName::Clock,
        (_, Step::Routes | Step::Save | Step::Exit | Step::Listen) => return None,
    })
}

/// One step that the keeper reads back in every run.
fn server_step(name: CheckName, readings: &Readings, read: bool) -> CheckResult {
    let fault = readings
        .faults
        .iter()
        .find(|s| step_of(&s.fault) == Some(name))
        .map(|s| {
            let mut fault = s.fault.clone();
            if fault.code == Code::EngineStopped {
                fault.values.extend([number("since", s.since)]);
            }
            fault
        });
    let amber = matches!(name, CheckName::AddressClash | CheckName::Clock);
    match fault {
        Some(f) if amber => CheckResult::Warn {
            code: f.code,
            values: f.values.clone(),
        },
        Some(f) => CheckResult::Broken {
            code: f.code,
            values: f.values.clone(),
        },
        None if read => CheckResult::Fine {
            values: Values::new(),
        },
        None => CheckResult::NotTested,
    }
}

fn port(state: &State, readings: &Readings, read: bool, now: Now) -> CheckResult {
    let fault = server_step(CheckName::Port, readings, false);
    if fault != CheckResult::NotTested {
        return fault;
    }
    let handshakes = readings
        .engines
        .values()
        .filter_map(|e| e.seen.as_ref())
        .flat_map(|s| s.peers.iter().filter_map(|p| p.handshake));
    let last = readings.arrived.values().copied().chain(handshakes).max();
    let port = state
        .networks
        .first()
        .map(|n| number("port", n.port.into()));
    let mut values: Values = port.into_iter().collect();
    match last {
        Some(at) => {
            values.extend([number("ago", now.wall.saturating_sub(at))]);
            CheckResult::Fine { values }
        }
        None if read => CheckResult::Broken {
            code: Code::NoPackets,
            values,
        },
        None => CheckResult::NotTested,
    }
}

/// What the sentence of a broken exit step shows beside its code: since when it is silent or
/// until when it is shut, and how many devices use it.
pub fn exit_values(state: &State, id: ExitId, found: &ExitState) -> Values {
    let devices = state.networks.iter().flat_map(|n| &n.devices);
    let using = devices
        .filter(|d| d.exit == ExitRef::Via(id) && matches!(d.admission, Admission::Active(_)))
        .count();
    let when = match found {
        ExitState::NoAnswer { since } => Some(number("since", *since)),
        ExitState::UsedUp { until } | ExitState::Refused { until, .. } => {
            until.map(|at| number("until", at))
        }
        _ => None,
    };
    let using = number("devices", using.try_into().unwrap_or(u64::MAX));
    when.into_iter().chain([using]).collect()
}

fn exit(state: &State, readings: &Readings, exit: ExitRef, now: Now) -> CheckResult {
    let broken = |code| CheckResult::Broken {
        code,
        values: Values::new(),
    };
    if readings.offline {
        return broken(Code::ServerOffline);
    }
    let ExitRef::Via(id) = exit else {
        return CheckResult::NotTested;
    };
    let found = exit_state(readings.exits.get(&id), now);
    let broken = |code| CheckResult::Broken {
        code,
        values: exit_values(state, id, &found),
    };
    match found {
        ExitState::Open { .. } => CheckResult::Fine {
            values: Values::new(),
        },
        ExitState::Connecting | ExitState::Off => CheckResult::NotTested,
        ExitState::NoAnswer { .. } => broken(Code::ExitNoAnswer),
        ExitState::UsedUp { .. } => broken(Code::FreeUsedUp),
        ExitState::Refused { .. } => broken(Code::FreeRefused),
    }
}

fn device(state: &State, readings: &Readings, id: &DeviceId, now: Now) -> CheckResult {
    let seen = live(state, readings, now).devices.remove(id);
    let ago = seen
        .and_then(|d| d.handshake)
        .map(|at| now.wall.saturating_sub(at));
    let values: Values = ago.map(|a| number("ago", a)).into_iter().collect();
    if ago.is_some_and(|a| a < 180) {
        CheckResult::Fine { values }
    } else {
        CheckResult::Warn {
            code: Code::NoPackets,
            values,
        }
    }
}

fn step(step: CheckName, exit: Option<ExitRef>, result: CheckResult) -> CheckStep {
    CheckStep { step, exit, result }
}

/// The steps as far as readings alone can tell, in the order of the route. Behind a broken
/// server step nothing is reached.
pub fn steps(
    state: &State,
    readings: &Readings,
    wanted: Option<&DeviceId>,
    now: Now,
) -> Vec<CheckStep> {
    let running = |n: &&crate::model::Network| !n.stopped;
    let read = state.networks.iter().any(|n| !n.stopped)
        && state.networks.iter().filter(running).all(|n| {
            let engine = readings.engines.get(&n.name);
            engine.is_some_and(|e| e.seen.is_some() && e.age < STALE)
        });
    let mut all = Vec::new();
    if let Some(id) = wanted {
        all.push(step(
            CheckName::Device,
            None,
            device(state, readings, id, now),
        ));
    }
    let server = |name| step(name, None, server_step(name, readings, read));
    all.extend([
        server(CheckName::Engine),
        step(CheckName::Port, None, port(state, readings, read, now)),
        server(CheckName::Forwarding),
        server(CheckName::OtherFirewalls),
        server(CheckName::Nat),
        server(CheckName::AddressClash),
    ]);
    let devices = state.networks.iter().flat_map(|n| &n.devices);
    let mut exits: Vec<ExitRef> = match wanted {
        Some(id) => devices.filter(|d| &d.id == id).map(|d| d.exit).collect(),
        None => std::iter::once(ExitRef::Direct)
            .chain(devices.map(|d| d.exit))
            .collect(),
    };
    exits.sort();
    exits.dedup();
    for way in exits {
        let result = exit(state, readings, way, now);
        all.extend([
            step(CheckName::Exit, Some(way), result),
            step(CheckName::Dns, Some(way), CheckResult::NotTested),
            step(CheckName::LargePackets, Some(way), CheckResult::NotTested),
        ]);
    }
    all.push(server(CheckName::Clock));
    if let Some(apps) = &readings.apps {
        let result = if apps.state == AppsState::On {
            CheckResult::Fine {
                values: Values::new(),
            }
        } else {
            CheckResult::Warn {
                code: apps.reason.unwrap_or(Code::NotReady),
                values: Values::new(),
            }
        };
        all.push(step(CheckName::Apps, None, result));
    }
    let cuts = |s: &CheckStep| {
        matches!(
            s.step,
            CheckName::Engine
                | CheckName::Port
                | CheckName::Forwarding
                | CheckName::OtherFirewalls
                | CheckName::Nat
        ) && matches!(s.result, CheckResult::Broken { .. })
    };
    if let Some(at) = all.iter().position(cuts) {
        for later in all.iter_mut().skip(at + 1) {
            later.result = CheckResult::NotReached;
        }
    }
    all
}

#[cfg(test)]
mod tests;

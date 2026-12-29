//! Readings to states and reasons, the only place that says Online.

use std::collections::BTreeMap;

use crate::code::{Code, Value, Values};
use crate::model::{Admission, Device, EngineKind, ExitId, ExitRef, Network, State, WhenDown};
use crate::tunnel::{Now, SeenPeer};
use crate::wire::{
    DeviceState, EngineState, ExitReading, ExitState, FaultDoc, ForestVpnLive, Live, LiveDevice,
    Readings, Step,
};

/// How old a handshake may be for its device to be Online, in seconds.
const FRESH: u64 = 180;

/// The fault that stands between the devices of a network and the internet.
fn blocking<'a>(readings: &'a Readings, net: &Network) -> Option<&'a crate::wire::Fault> {
    let blocks = |step| !matches!(step, Step::Save | Step::Exit | Step::Listen | Step::Clock);
    // A route left out is one LAN's, and a device that is connected has reached the port.
    let warns = |code| {
        matches!(
            code,
            Code::RouteLeftOut | Code::NoPackets | Code::NoPublicAddress
        )
    };
    let mine = |n: &Option<crate::model::IfName>| n.as_ref().is_none_or(|n| n == &net.name);
    let faults = readings.faults.iter().map(|s| &s.fault);
    faults
        .filter(|f| blocks(f.step) && !warns(f.code) && mine(&f.network))
        .min_by_key(|f| f.step)
}

pub(crate) fn exit_state(reading: Option<&ExitReading>, now: Now) -> ExitState {
    let Some(reading) = reading else {
        return ExitState::Connecting;
    };
    let status = reading.status.as_ref();
    if let Some(status) = status.filter(|s| s.state == EngineState::StoppedRefused) {
        let code = status.reason.clone().unwrap_or_default();
        return match code.as_str() {
            "cp.quota_exceeded" | "cp.data_cap_reached" => ExitState::UsedUp {
                until: status.until,
            },
            _ => ExitState::Refused {
                code,
                until: status.until,
            },
        };
    }
    match &reading.answered {
        _ if reading.misses >= 3 => ExitState::NoAnswer {
            since: reading.silent_since.unwrap_or(now.wall),
        },
        // An engine that is down between two starts is not open, whatever it answered before.
        Some(probe) if status.is_none_or(|s| s.state != EngineState::NotRunning) => {
            ExitState::Open { since: probe.at }
        }
        _ => ExitState::Connecting,
    }
}

/// Why a device that is connected still cannot reach the internet through its exit.
fn exit_reason(state: &State, readings: &Readings, id: ExitId, now: Now) -> Option<DeviceState> {
    // None where the exit is not there any more.
    let name = state.exits.iter().find(|e| e.id() == id).map(|e| match e {
        crate::model::Exit::File { name, .. } => name.to_string(),
        crate::model::Exit::ForestVpn { .. } => "ForestVPN".to_owned(),
    });
    let no = |reason, until: Option<u64>| {
        let mut values = Values::new();
        if reason == Code::ExitNoAnswer {
            values.extend(name.clone().map(|n| ("name".to_owned(), Value::Text(n))));
        }
        values.extend(until.map(|u| ("until".to_owned(), Value::Number(u))));
        Some(DeviceState::NoInternet { reason, values })
    };
    let Some(exit) = state.exits.iter().find(|e| e.id() == id) else {
        return no(Code::ExitNoAnswer, None);
    };
    let when_down = match exit {
        crate::model::Exit::File { when_down, .. }
        | crate::model::Exit::ForestVpn { when_down, .. } => *when_down,
    };
    let (reason, until) = match exit_state(readings.exits.get(&id), now) {
        ExitState::Open { .. } | ExitState::Off => return None,
        // Its devices were moved past it and stay there while the engine starts again.
        ExitState::Connecting
            if when_down == WhenDown::Direct
                && readings.exits.get(&id).is_some_and(|r| r.fallen) =>
        {
            return None
        }
        ExitState::Connecting => return no(Code::ExitConnecting, None),
        ExitState::NoAnswer { .. } => (Code::ExitNoAnswer, None),
        ExitState::UsedUp { until } => (Code::FreeUsedUp, until),
        ExitState::Refused { until, .. } => (Code::FreeRefused, until),
    };
    // Its devices leave from the server's own address meanwhile.
    match when_down {
        WhenDown::Direct => None,
        WhenDown::Block => no(reason, until),
    }
}

fn peer<'a>(readings: &'a Readings, net: &Network, device: &Device) -> Option<&'a SeenPeer> {
    let key = crate::conf::render::device_key(device)?.public;
    let seen = readings.engines.get(&net.name)?.seen.as_ref()?;
    seen.peers.iter().find(|p| p.peer.key == key)
}

fn device(
    state: &State,
    readings: &Readings,
    net: &Network,
    device: &Device,
    now: Now,
) -> LiveDevice {
    let peer = peer(readings, net, device);
    let key = crate::conf::render::device_key(device);
    let traffic = key
        .and_then(|k| readings.traffic.get(&k.public))
        .copied()
        .unwrap_or_default();
    let handshake = peer.and_then(|p| p.handshake);
    let recent = handshake.is_some_and(|at| now.wall.saturating_sub(at) < FRESH);
    // On fvpnq a handshake that was only answered proves nothing about the way back.
    let connected = recent && (net.engine != EngineKind::Fvpnq || traffic.heard > handshake);
    let clock_unsure = readings
        .faults
        .iter()
        .any(|s| s.fault.code == Code::ClockUnsure);
    let over = device.ends.is_some_and(|at| at <= now.wall) && !clock_unsure;
    let no = |fault: &crate::wire::Fault| DeviceState::NoInternet {
        reason: fault.code,
        values: fault.values.clone(),
    };
    let word = match device.admission {
        Admission::Paused { .. } => DeviceState::Paused,
        Admission::Waiting(_) => DeviceState::NeverConnected,
        Admission::Ended { .. } => DeviceState::Ended,
        Admission::Active(_) if over => DeviceState::Ended,
        Admission::Active(_) => match blocking(readings, net) {
            Some(fault)
                if connected || matches!(fault.code, Code::EngineStopped | Code::ModuleMissing) =>
            {
                no(fault)
            }
            _ if connected && readings.offline => DeviceState::NoInternet {
                reason: Code::ServerOffline,
                values: Values::new(),
            },
            _ if connected => match device.exit {
                ExitRef::Via(id) => {
                    exit_reason(state, readings, id, now).unwrap_or(DeviceState::Online)
                }
                ExitRef::Direct => DeviceState::Online,
            },
            _ if handshake.is_some() => DeviceState::LastSeen,
            _ => DeviceState::NeverConnected,
        },
    };
    let endpoint = peer.and_then(|p| p.peer.endpoint).map(|e| e.ip());
    LiveDevice {
        state: word,
        handshake,
        from: connected.then(|| traffic.from.or(endpoint)).flatten(),
        down: traffic.down,
        up: traffic.up,
        day: traffic.day,
        quantum: peer.and_then(|p| p.quantum) == Some(true),
    }
}

/// The live document. The revision, what waits to be confirmed, the files changed outside and
/// the running jobs are the keeper's to add.
pub fn live(state: &State, readings: &Readings, now: Now) -> Live {
    let mut devices = BTreeMap::new();
    let mut old_address = Vec::new();
    let mut used = Vec::new();
    for net in &state.networks {
        for d in &net.devices {
            devices.insert(d.id.clone(), device(state, readings, net, d, now));
            old_address.extend(d.old_address.as_ref().map(|_| d.id.clone()));
            if let (ExitRef::Via(id), Admission::Active(_)) = (d.exit, &d.admission) {
                used.push(id);
            }
        }
    }
    let exits = state
        .exits
        .iter()
        .map(|exit| {
            let id = exit.id();
            let word = if used.contains(&id) {
                exit_state(readings.exits.get(&id), now)
            } else {
                ExitState::Off
            };
            (id, word)
        })
        .collect();
    Live {
        at: now.wall,
        faults: readings
            .faults
            .iter()
            .cloned()
            .map(FaultDoc::from)
            .collect(),
        devices,
        exits,
        apps: readings.apps.clone(),
        forestvpn: readings.forestvpn.as_ref().map(|s| ForestVpnLive {
            linked: s.linked,
            tier: s.tier,
            city: s.city.clone(),
            refused_change: s.refused_change.clone(),
        }),
        arrived: readings.arrived.clone(),
        old_address,
        ..Live::default()
    }
}

#[cfg(test)]
pub(crate) mod tests;

//! Prometheus text of the live document. Devices are named by their ids, and no address is in it.

use std::collections::BTreeMap;
use std::fmt::Write;

use wgrest_core::wire::{DeviceState, ExitState, Live, LiveDevice};

/// The word of a serialised unit variant, as the API has it.
fn word(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn state_word(state: &DeviceState) -> &'static str {
    match state {
        DeviceState::Online => "online",
        DeviceState::LastSeen => "last_seen",
        DeviceState::NeverConnected => "never_connected",
        DeviceState::Paused => "paused",
        DeviceState::Ended => "ended",
        DeviceState::NoInternet { .. } => "no_internet",
    }
}

const STATES: [&str; 6] = [
    "online",
    "last_seen",
    "never_connected",
    "paused",
    "ended",
    "no_internet",
];

/// One gauge with its lines of labels and value. Every label is an id, an interface name or a
/// code, none of which can hold a quote or a line break.
fn gauge(out: &mut String, name: &str, help: &str, lines: impl Iterator<Item = (String, u64)>) {
    // Writing into a String cannot fail.
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} gauge");
    for (labels, value) in lines {
        let _ = writeln!(out, "{name}{labels} {value}");
    }
}

/// The numbers.
pub fn text(live: &Live) -> String {
    let mut out = String::new();
    gauge(
        &mut out,
        "wgrest_live_timestamp_seconds",
        "Unix time of these numbers.",
        [(String::new(), live.at)].into_iter(),
    );
    gauge(
        &mut out,
        "wgrest_devices",
        "Devices by state.",
        STATES.iter().map(|state| {
            let many = live.devices.values();
            let count = many.filter(|d| state_word(&d.state) == *state).count();
            (format!("{{state=\"{state}\"}}"), count as u64)
        }),
    );
    type Read = fn(&LiveDevice) -> Option<u64>;
    let per_device: [(&str, &str, Read); 5] = [
        (
            "wgrest_device_online",
            "1 while the device is online.",
            |d| Some(u64::from(d.state == DeviceState::Online)),
        ),
        (
            "wgrest_device_last_handshake_seconds",
            "Unix time of the last handshake.",
            |d| d.handshake,
        ),
        (
            "wgrest_device_down_bytes_per_second",
            "Traffic to the device.",
            |d| Some(d.down),
        ),
        (
            "wgrest_device_up_bytes_per_second",
            "Traffic from the device.",
            |d| Some(d.up),
        ),
        ("wgrest_device_day_bytes", "Bytes in 24 hours.", |d| {
            Some(d.day)
        }),
    ];
    for (name, help, read) in per_device {
        let lines = live
            .devices
            .iter()
            .filter_map(|(id, d)| Some((format!("{{device=\"{id}\"}}"), read(d)?)));
        gauge(&mut out, name, help, lines);
    }
    gauge(
        &mut out,
        "wgrest_exit_open",
        "1 while the exit answers; not there while it is off.",
        live.exits
            .iter()
            .filter(|(_, state)| **state != ExitState::Off)
            .map(|(id, state)| {
                let open = matches!(state, ExitState::Open { .. });
                (format!("{{exit=\"{id}\"}}"), u64::from(open))
            }),
    );
    // Two faults can differ in their values only, and Prometheus takes a series once.
    let mut faults = BTreeMap::new();
    for f in &live.faults {
        let network = f.network.as_ref().map(|n| n.as_str()).unwrap_or_default();
        let labels = format!(
            "{{step=\"{}\",code=\"{}\",network=\"{network}\"}}",
            word(&f.step),
            f.code.as_str()
        );
        let since = faults.entry(labels).or_insert(f.since);
        *since = f.since.min(*since);
    }
    gauge(
        &mut out,
        "wgrest_fault_since_seconds",
        "Unix time since which a step, code and network has a fault that stands.",
        faults.into_iter(),
    );
    gauge(
        &mut out,
        "wgrest_network_last_packet_seconds",
        "Unix time a packet last arrived.",
        live.arrived
            .iter()
            .map(|(name, at)| (format!("{{network=\"{name}\"}}"), *at)),
    );
    out
}

#[cfg(test)]
mod tests;

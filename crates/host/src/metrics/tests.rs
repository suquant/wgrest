use wgrest_core::code::{Code, Values};
use wgrest_core::wire::{DeviceState, ExitState, FaultDoc, Live, LiveDevice, Step};

use super::*;

fn live() -> Live {
    let mut live = Live {
        at: 1000,
        ..Live::default()
    };
    let device = |state, handshake| LiveDevice {
        state,
        handshake,
        from: Some("203.0.113.77".parse().unwrap()),
        down: 11,
        up: 22,
        day: 33,
        quantum: false,
    };
    live.devices.insert(
        "aaaaaaaa".parse().unwrap(),
        device(DeviceState::Online, Some(990)),
    );
    live.devices.insert(
        "bbbbbbbb".parse().unwrap(),
        device(DeviceState::NeverConnected, None),
    );
    live.exits
        .insert("forestvpn".parse().unwrap(), ExitState::Open { since: 5 });
    live.exits
        .insert("7101".parse().unwrap(), ExitState::NoAnswer { since: 900 });
    live.faults.push(FaultDoc {
        step: Step::Exit,
        network: Some("wg0".parse().unwrap()),
        code: Code::ExitNoAnswer,
        values: Values::new(),
        since: 900,
        retry_at: None,
    });
    live.arrived.insert("wg0".parse().unwrap(), 995);
    live
}

#[test]
fn the_numbers_of_the_live_document() {
    let text = text(&live());
    for line in [
        "# TYPE wgrest_devices gauge",
        "wgrest_devices{state=\"online\"} 1",
        "wgrest_devices{state=\"never_connected\"} 1",
        "wgrest_devices{state=\"paused\"} 0",
        "wgrest_device_online{device=\"aaaaaaaa\"} 1",
        "wgrest_device_online{device=\"bbbbbbbb\"} 0",
        "wgrest_device_last_handshake_seconds{device=\"aaaaaaaa\"} 990",
        "wgrest_device_down_bytes_per_second{device=\"aaaaaaaa\"} 11",
        "wgrest_device_up_bytes_per_second{device=\"aaaaaaaa\"} 22",
        "wgrest_device_day_bytes{device=\"aaaaaaaa\"} 33",
        "wgrest_exit_open{exit=\"forestvpn\"} 1",
        "wgrest_exit_open{exit=\"7101\"} 0",
        "wgrest_fault_since_seconds{step=\"exit\",code=\"exit_no_answer\",network=\"wg0\"} 900",
        "wgrest_network_last_packet_seconds{network=\"wg0\"} 995",
        "wgrest_live_timestamp_seconds 1000",
    ] {
        assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    }
    assert!(!text.contains("last_handshake_seconds{device=\"bbbbbbbb\"}"));
    assert!(!text.contains("203.0.113"), "no source address: {text}");
    assert!(text.ends_with('\n'));
}

#[test]
fn an_exit_that_is_off_is_not_reported_as_down() {
    let mut live = live();
    live.exits.insert("7102".parse().unwrap(), ExitState::Off);
    assert!(!text(&live).contains("exit=\"7102\""));
}

/// Docker and ufw can both drop what one network sends. Prometheus takes a series once.
#[test]
fn two_faults_with_one_name_are_one_line() {
    let mut live = live();
    let mut again = live.faults[0].clone();
    again.since = 800;
    live.faults.push(again);
    let text = text(&live);
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("wgrest_fault_since_seconds{"))
        .collect();
    assert_eq!(
        lines,
        ["wgrest_fault_since_seconds{step=\"exit\",code=\"exit_no_answer\",network=\"wg0\"} 800"]
    );
}

/// The names that the rules and the board ask for are names that are given.
#[test]
fn the_alert_rules_and_the_board_ask_for_what_is_there() {
    let text = text(&live());
    for file in [
        include_str!("../../../../docs/monitoring/alerts.yml"),
        include_str!("../../../../docs/monitoring/grafana.json"),
    ] {
        let mut asked = 0;
        for name in file.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if name.starts_with("wgrest_") {
                assert!(text.contains(&format!("# TYPE {name} ")), "{name}");
                asked += 1;
            }
        }
        assert!(asked >= 3, "{asked}");
    }
}

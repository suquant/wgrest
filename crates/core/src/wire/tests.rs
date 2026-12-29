use super::*;
use crate::model::*;
use crate::tunnel::SecretKey;

fn secret(text: &str) -> Secret {
    Secret::new(text.into())
}

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

fn id() -> DeviceId {
    "k7m2q9x4".parse().unwrap()
}

fn net() -> IfName {
    "wg0".parse().unwrap()
}

fn key() -> crate::tunnel::PublicKey {
    SecretKey::new([7; 32]).public().unwrap()
}

/// Each value gives exactly its line of the golden file, and the line gives the value back.
#[track_caller]
fn pinned<T>(values: &[T], golden: &str)
where
    T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let lines: Vec<&str> = golden.lines().collect();
    let made: Vec<String> = values
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect();
    assert_eq!(made.join("\n"), lines.join("\n"));
    for (value, line) in values.iter().zip(lines) {
        assert_eq!(&serde_json::from_str::<T>(line).unwrap(), value, "{line}");
    }
}

mod values;

#[test]
fn an_open_pairing_prints_no_code() {
    let pair = values::pair();
    assert_eq!(format!("{pair:?}"), "Pair { until: 6, .. }");
}

#[test]
fn every_message() {
    pinned(
        &values::messages(),
        include_str!("tests/golden/messages.jsonl"),
    );
}

#[test]
fn every_answer() {
    pinned(
        &values::replies(),
        include_str!("tests/golden/replies.jsonl"),
    );
}

#[test]
fn every_document() {
    pinned(
        &values::documents(),
        include_str!("tests/golden/documents.jsonl"),
    );
}

// A 3.2 program asks a 3.1.1 keeper in the seconds between the swap and the restart.
#[test]
fn a_state_of_3_1_1_is_read() {
    let states = include_str!("tests/golden/documents.jsonl");
    let old = states
        .lines()
        .next()
        .unwrap()
        .replace(r#""no_ipv6":false,"#, "");
    assert!(!old.contains("no_ipv6"));
    serde_json::from_str::<Document>(&old).unwrap();
}

#[test]
fn the_live_document_of_the_design() {
    // The example of the design, plus what a full struct always carries.
    let json = r#"{"revision":"9c1f03aa52d07be4","at":1798102800,"faults":[{"step":"other_firewalls","network":"wg0","code":"dropped_by","values":{"name":"Docker"},"since":1798102700}],"devices":{"k7m2q9x4":{"state":"no_internet","reason":"dropped_by","handshake":1798102798,"from":"203.0.113.9","down":0,"up":80000,"day":1840000000}},"exits":{"7101":{"state":"no_answer","since":1798099560}},"apps":{"state":"on","using":2,"name":"attic-server"},"forestvpn":null,"arrived":{"wg0":1798102799},"confirm":null,"changed":[],"old_address":["p3x8c1va"],"check":null,"job":null,"pair":null,"upgrade":null}"#;
    let live: Live = serde_json::from_str(json).unwrap();
    assert_eq!(serde_json::to_string(&live).unwrap(), json);
}

#[test]
fn a_message_with_what_does_not_belong_is_refused() {
    for bad in [
        r#"{"id":1,"do":"hello","cmd":"id"}"#,
        r#"{"id":1,"do":"run"}"#,
        r#"{"id":1}"#,
        r#"{"id":1,"do":{"login":{"name":"a","password":"b","root":true}}}"#,
        r#"{"id":1,"auth":{"root":""},"do":"hello"}"#,
        r#"{"id":1,"do":{"change":{"change":{"set_password":{"admin":"a","hash":"b"}}}}}"#,
    ] {
        assert!(serde_json::from_str::<Message>(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_message_does_not_print_what_it_carries() {
    for message in values::messages() {
        let text = format!("{message:?}");
        assert!(!text.contains("hunter2"), "{text}");
    }
}

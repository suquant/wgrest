use std::net::Ipv4Addr;

use super::read;
use crate::code::{Code, Value};

const FULL: &str = include_str!("../../../../tests/fixtures/provider/full.conf");
const MINIMAL: &str = include_str!("../../../../tests/fixtures/provider/minimal.conf");

#[test]
fn a_whole_file_is_read_and_its_commands_are_left_out_and_named() {
    let file = read(FULL).unwrap();
    let nets: Vec<String> = file.addresses.iter().map(ToString::to_string).collect();
    assert_eq!(nets, ["10.66.12.7/32", "fd00:66::7/128"]);
    assert_eq!(file.dns, Some(Ipv4Addr::new(10, 64, 0, 1)));
    assert_eq!(file.mtu, Some(1380));
    assert_eq!(file.left_out, ["PostUp", "PreDown"]);
    let peer = file.peers.first().unwrap();
    assert_eq!(peer.endpoint, "vpn.example.net:51820");
    assert_eq!(peer.keepalive, 25);
    assert!(peer.shared.is_some());
    assert_eq!(peer.allowed.len(), 2);
}

#[test]
fn any_case_crlf_and_a_bare_address_are_taken() {
    let file = read(MINIMAL).unwrap();
    assert_eq!(file.addresses.first().unwrap().to_string(), "10.0.0.2/32");
    assert_eq!(file.peers.first().unwrap().endpoint, "[2001:db8::1]:51820");
    assert_eq!((file.dns, file.mtu, file.left_out.len()), (None, None, 0));
}

fn refused(text: &str, line: u64) {
    let refusal = read(text).unwrap_err();
    assert_eq!(refusal.code, Code::ExitFileInvalid, "{text}");
    assert_eq!(refusal.field, Some("file"));
    assert_eq!(
        refusal.values.get("line"),
        Some(&Value::Number(line)),
        "{text}"
    );
}

#[test]
fn what_cannot_work_is_refused_with_its_line() {
    let without = |key: &str| -> String {
        MINIMAL
            .lines()
            .filter(|l| !l.starts_with(key))
            .map(|l| format!("{l}\n"))
            .collect()
    };
    for key in [
        "privatekey",
        "address",
        "publickey",
        "endpoint",
        "allowedips",
    ] {
        refused(&without(key), 0);
    }
    // Only a part of the internet goes into the tunnel: not an exit.
    refused(&MINIMAL.replace("0.0.0.0/0", "10.0.0.0/8"), 0);
    refused(&MINIMAL.replace("51820", "0"), 6);
    refused(&MINIMAL.replace("[2001:db8::1]:", "a b:"), 6);
    refused(&MINIMAL.replace("10.0.0.2", "ten"), 3);
    // A setting that changes the protocol, which plain WireGuard does not speak.
    refused(&MINIMAL.replace("address=", "Jc = 4\r\naddress="), 3);
    refused(&format!("{MINIMAL}[Other]\n"), 8);
    refused(&format!("{MINIMAL}[Interface]\n"), 8);
    refused("just words\n", 1);
    refused("", 0);
    // A key with which anybody could speak.
    let zero = crate::tunnel::base64_key(&[0; 32]);
    let start = MINIMAL.find("publickey=").unwrap() + "publickey=".len();
    let mut low = MINIMAL.to_owned();
    low.replace_range(start..start + 44, &zero);
    refused(&low, 5);
}

#[test]
fn a_file_larger_than_its_route_takes_is_refused() {
    let long = format!("{MINIMAL}{}", "# x\n".repeat(70_000));
    assert_eq!(read(&long).unwrap_err().code, Code::TooLarge);
}

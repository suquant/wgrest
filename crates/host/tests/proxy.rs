//! The keeper behind a proxy on another machine: where a change is kept, and what the address
//! for devices is not taken from.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use serde_json::{json, Value};
use wgrest_core::wire::Message;
use wgrest_host::keeper::Keeper;

use support::{change, code, files, keeper, saved, token, web, world, OUTSIDE};

/// The contract's files behind a proxy, with or without an address for devices.
fn behind(address: bool) -> Vec<(&'static str, String)> {
    let mut files = files(false);
    for (name, text) in &mut files {
        if *name == "wgrest.conf" {
            let certificate = "# Certificate = off vpn.example.net";
            *text = text.replace(certificate, "# Proxy = dash.example.net 172.20.0.5");
            if !address {
                *text = text.replace("# Address = vpn.example.net\n", "");
            }
        }
    }
    files
}

/// `ask` of a browser that has the page open at this name.
fn at(keeper: &mut Keeper, host: &str, auth: &Value, act: Value, connection: u64) -> Value {
    let mut message = serde_json::to_value(web(7, auth, act, OUTSIDE, connection)).unwrap();
    message["via"]["host"] = json!(host);
    let message: Message = serde_json::from_value(message).unwrap();
    serde_json::to_value(keeper.answer(message).reply).unwrap()
}

#[test]
fn a_change_is_kept_only_where_the_page_will_still_answer() {
    let world = world(&behind(true));
    let mut keeper = keeper(&world);
    let proxy = json!({"proxy": {"name": "dahs.example.net", "from": "172.20.0.5/32"}});
    let edit = json!({"edit_settings": {"etag": "*", "edit": {"certificate": proxy}}});
    let reply = at(&mut keeper, "dash.example.net", &token(), change(edit), 1);
    let confirm = json!({"confirm": {"id": reply["written"]["confirm"]["id"]}});
    let reply = at(
        &mut keeper,
        "dash.example.net",
        &token(),
        confirm.clone(),
        2,
    );
    assert_eq!(code(&reply), "confirm_elsewhere");
    assert!(!saved(&world).contains("dahs"));
    // It still waits, and the new name keeps it.
    let reply = at(&mut keeper, "DAHS.example.net", &token(), confirm, 3);
    assert!(reply.get("written").is_some(), "{reply}");
    assert!(saved(&world).contains("# Proxy = dahs.example.net 172.20.0.5"));
}

#[test]
fn the_name_of_the_proxy_is_not_taken_as_the_address_for_devices() {
    for (host, taken) in [("dash.example.net", false), ("203.0.113.5", true)] {
        let world = world(&behind(false));
        let mut keeper = keeper(&world);
        let login = json!({"login": {"name": "rosa", "password": "contract-password"}});
        let reply = at(&mut keeper, host, &Value::Null, login, 1);
        assert!(reply.get("session").is_some(), "{reply}");
        assert_eq!(saved(&world).contains("# Address = "), taken, "{host}");
    }
}

//! The check, its repairs, the report and the engine file, as the keeper runs them.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;

use serde_json::{json, Value};
use wgrest_core::wire::ForestVpnCtx;
use wgrest_doubles::lock;
use wgrest_host::keeper::Keeper;

use support::{ask, change, code, files, keeper, later, session, token, until, world, World};

fn plain() -> (Arc<World>, Keeper) {
    let world = world(&files(false));
    let keeper = keeper(&world);
    (world, keeper)
}

fn live(keeper: &mut Keeper) -> Value {
    ask(keeper, &token(), json!({"read": "live"}))["doc"]["live"].clone()
}

#[test]
fn a_check_runs_beside_the_thread_and_one_at_a_time() {
    let (world, mut keeper) = plain();
    let gate = lock(&world.check_gate);
    let reply = ask(&mut keeper, &token(), json!({"check": {}}));
    assert_eq!(reply["check"]["running"], true, "{reply}");
    assert_eq!(
        code(&ask(&mut keeper, &token(), json!({"check": {}}))),
        "busy"
    );
    // Other messages are answered meanwhile.
    assert!(live(&mut keeper)["check"]["running"].as_bool().unwrap());
    drop(gate);
    until(&mut keeper, |k| live(k)["check"]["running"] == false);
    assert_eq!(live(&mut keeper)["check"]["steps"][0]["step"], "engine");
}

#[test]
fn the_report_has_no_name_key_or_address() {
    let (_world, mut keeper) = plain();
    ask(&mut keeper, &token(), json!({"check": {}}));
    until(&mut keeper, |k| live(k)["check"]["running"] == false);
    let reply = ask(&mut keeper, &token(), json!({"read": "report"}));
    let report = reply["doc"]["report"].as_str().unwrap();
    assert!(report.contains("engine: broken engine_stopped"), "{report}");
    for secret in ["Rosa", "wg0", "10.86.", "attic", "="] {
        assert!(!report.contains(secret), "{secret}: {report}");
    }
}

#[test]
fn one_named_repair_at_a_time() {
    let (world, mut keeper) = plain();
    for step in ["forwarding", "nat"] {
        let reply = ask(&mut keeper, &token(), json!({"fix": {"step": step}}));
        assert_eq!(reply["written"]["confirm"], Value::Null, "{reply}");
    }
    assert_eq!(*lock(&world.fixed), ["forwarding", "nat"]);
    let reply = ask(
        &mut keeper,
        &token(),
        json!({"fix": {"step": "other_firewalls"}}),
    );
    assert!(reply["written"]["revision"].is_string(), "{reply}");
    assert!(support::saved(&world).contains("OtherFirewalls = manage"));
    // Large packets: nothing measured, nothing lowered.
    let fix = json!({"fix": {"step": "mtu"}});
    assert_eq!(code(&ask(&mut keeper, &token(), fix.clone())), "not_found");
    ask(&mut keeper, &token(), json!({"check": {}}));
    until(&mut keeper, |k| live(k)["check"]["running"] == false);
    ask(&mut keeper, &token(), fix);
    assert!(support::saved(&world).contains("MTU = 1380"));
}

#[test]
fn a_full_path_says_free_used_up_where_forestvpn_refused() {
    let (world, mut keeper) = plain();
    *lock(&world.forestvpn) = ForestVpnCtx {
        engine: true,
        linked: true,
        free: true,
        ..ForestVpnCtx::default()
    };
    let what = json!({"add_exit": {"forestvpn": {"location": "smart", "when_down": "block",
        "devices": ["p3x8c1va"], "spend_connection": true}}});
    ask(&mut keeper, &token(), change(what));
    *lock(&world.engine_state) = Some((
        wgrest_core::wire::EngineState::StoppedRefused,
        Some("cp.quota_exceeded"),
    ));
    later(&world, &mut keeper, 11);
    until(&mut keeper, |k| {
        live(k)["exits"]["forestvpn"]["state"] == "used_up"
    });
    ask(&mut keeper, &token(), json!({"check": {}}));
    until(&mut keeper, |k| live(k)["check"]["running"] == false);
    let steps = live(&mut keeper)["check"]["steps"].clone();
    assert_eq!(steps[1]["code"], "free_used_up", "{steps}");
    assert_eq!(steps[1]["values"]["until"], 4_000_000_000_u64, "{steps}");
    assert_eq!(steps[1]["values"]["devices"], 1, "{steps}");
}

#[test]
fn the_engine_is_installed_from_what_lies_there_and_goes_back_if_it_does_not_answer() {
    let (world, mut keeper) = plain();
    let session = session(&mut keeper);
    *lock(&world.forestvpn) = ForestVpnCtx {
        engine: true,
        linked: true,
        free: true,
        ..ForestVpnCtx::default()
    };
    let what = json!({"add_exit": {"forestvpn": {"location": "smart", "when_down": "block",
        "devices": [], "spend_connection": true}}});
    // Before anybody asks it: an answer from before the installation would count.
    *lock(&world.silent) = true;
    ask(&mut keeper, &token(), change(what));
    assert_eq!(
        code(&ask(&mut keeper, &token(), json!("engine_install"))),
        "password_again"
    );
    assert_eq!(ask(&mut keeper, &session, json!("engine_install")), "done");
    assert!(support::saved(&world).contains("EngineSeq = 7"));
    later(&world, &mut keeper, 61);
    until(&mut keeper, |_| {
        lock(&world.order).contains(&"engine_back".to_owned())
    });
}

#[test]
fn removing_the_engine_takes_what_needed_it_along() {
    let (world, mut keeper) = plain();
    let session = session(&mut keeper);
    *lock(&world.forestvpn) = ForestVpnCtx {
        engine: true,
        linked: true,
        free: false,
        apps_possible: true,
        openwrt: false,
    };
    ask(
        &mut keeper,
        &token(),
        change(json!({"forestvpn_apps": {"on": true, "spend_connection": true}})),
    );
    let edit = json!({"edit_network": {"name": "wg0", "etag": "*", "edit": {"engine": "fvpnq"}}});
    ask(&mut keeper, &token(), change(edit));
    assert_eq!(ask(&mut keeper, &session, json!("engine_remove")), "done");
    assert!(lock(&world.order).contains(&"unlink".to_owned()));
    assert!(lock(&world.order).contains(&"engine_remove".to_owned()));
    let saved = support::saved(&world);
    assert!(!saved.contains("ForestVPNApps = on"), "{saved}");
    assert!(!saved.contains("Engine = fvpnq"), "{saved}");
    assert!(lock(&world.supervisor.running).is_empty());
}

// The identity goes with the engine, also when ForestVPN could not be told: there is no account
// left that the page could unlink.
#[test]
fn no_account_is_shown_after_the_engine_was_removed() {
    let (world, mut keeper) = plain();
    let session = session(&mut keeper);
    *lock(&world.forestvpn) = ForestVpnCtx {
        engine: true,
        linked: true,
        free: false,
        apps_possible: true,
        openwrt: false,
    };
    let on = json!({"forestvpn_apps": {"on": true, "spend_connection": true}});
    ask(&mut keeper, &token(), change(on));
    until(&mut keeper, |k| live(k)["forestvpn"]["linked"] == true);
    *lock(&world.stays_linked) = true;
    assert_eq!(ask(&mut keeper, &session, json!("engine_remove")), "done");
    let shown = live(&mut keeper)["forestvpn"].clone();
    assert_ne!(shown["linked"], true, "{shown}");
}

// Else the page says "Downloading" for ever, and its button cannot be pressed.
#[test]
fn a_download_ends_with_the_web_that_made_it() {
    let (_world, mut keeper) = plain();
    let job = json!({"kind": "download", "done": 1, "total": 2, "failed": null});
    let certificate = json!({"fingerprint": "AA", "until": 1});
    let report = json!({"web_report": {"certificate": certificate, "download": job}});
    ask(&mut keeper, &Value::Null, report);
    assert_eq!(live(&mut keeper)["job"]["done"], 1);
    keeper.web_gone();
    assert_eq!(live(&mut keeper)["job"], Value::Null);
}

#[test]
fn a_certificate_that_ends_soon_is_a_fault() {
    let (_world, mut keeper) = plain();
    let soon = json!({"web_report": {"certificate": {"fingerprint": "AA", "until": 1}}});
    let edit = json!({"edit_settings": {"etag": "*", "edit": {
        "certificate": {"lets_encrypt": "vpn.example.net"}}}});
    ask(&mut keeper, &token(), change(edit));
    ask(&mut keeper, &Value::Null, soon);
    let faults = live(&mut keeper)["faults"].clone();
    assert!(
        faults.to_string().contains("certificate_expiring"),
        "{faults}"
    );
}

// A fault that 3.1.1 did not show would make `wgrest upgrade` put 3.1.1 back: the shell says
// this one from the state.
#[test]
fn a_page_on_one_ipv6_address_of_a_kernel_without_ipv6_is_no_new_fault() {
    let faults = |none: bool| {
        let (world, mut keeper) = plain();
        *lock(&world.no_six) = none;
        let edit = json!({"edit_settings": {"etag": "*", "edit": {
            "listen": "[fd00::1]:8443", "certificate": "own"}}});
        ask(&mut keeper, &token(), change(edit));
        let all = live(&mut keeper)["faults"].clone();
        let all = all.as_array().unwrap().iter();
        all.map(|f| f["code"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(faults(true), faults(false));
}

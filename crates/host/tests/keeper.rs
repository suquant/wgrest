//! The keeper's answers over parts in memory: what is applied, saved, put back and told.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde_json::{json, Value};
use wgrest_core::wire::{Answer, ForestVpnCtx, Kind, Step};
use wgrest_doubles::lock;
use wgrest_host::keeper::Keeper;
use wgrest_host::seams::StoreError;
use wgrest_host::store_files::FileStore;

use support::{
    ask, ask_from, change, code, files, folder, keeper, later, parts, public, saved, session,
    token, web, world, World, OUTSIDE, TOKEN,
};

/// Rosa's phone in the VPN.
const PHONE: &str = "10.86.12.2";

fn add() -> Value {
    change(json!({"add_device": {"name": "phone", "public_key": public(3)}}))
}

fn pause() -> Value {
    change(json!({"pause": {"device": "k7m2q9x4"}}))
}

fn port(port: u16) -> Value {
    change(json!({"edit_network": {"name": "wg0", "etag": "*", "edit": {"port": port}}}))
}

/// The devices the kernel has.
fn peers(world: &World) -> usize {
    let nets = lock(&world.engine.nets);
    nets.get(&"wg0".parse().unwrap())
        .map_or(0, |seen| seen.peers.len())
}

fn kernel_port(world: &World) -> u16 {
    lock(&world.engine.nets)[&"wg0".parse().unwrap()].port
}

fn refuse_saves(world: &World, how: Option<StoreError>) {
    lock(&world.disk).as_mut().unwrap().store.refuse = how;
}

fn plain() -> (Arc<World>, Keeper) {
    let world = world(&files(false));
    let keeper = keeper(&world);
    (world, keeper)
}

#[test]
fn a_device_is_applied_and_saved() {
    let (world, mut keeper) = plain();
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(reply["written"]["confirm"], Value::Null, "{reply}");
    assert_eq!(peers(&world), 3);
    assert!(saved(&world).contains("# Name = phone"));
}

#[test]
fn what_cannot_be_saved_is_taken_back() {
    let (world, mut keeper) = plain();
    refuse_saves(&world, Some(StoreError::DiskFull));
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(code(&reply), "disk_full");
    assert_eq!(peers(&world), 2);
    assert!(!saved(&world).contains("# Name = phone"));
    // A file that cannot be changed is not a full disk.
    refuse_saves(&world, Some(StoreError::Io(1)));
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(code(&reply), "not_applied");
    assert_eq!(
        reply["error"]["values"],
        json!({"errno": 1, "step": "save"})
    );
}

#[test]
fn a_pause_on_a_full_disk_holds_and_is_saved_when_there_is_room() {
    let (world, mut keeper) = plain();
    refuse_saves(&world, Some(StoreError::DiskFull));
    let reply = ask(&mut keeper, &token(), pause());
    assert_eq!(
        reply["written"]["faults"][0]["code"], "disk_full",
        "{reply}"
    );
    assert_eq!(peers(&world), 1);
    // Still so after a run of the routine, and shown so.
    later(&world, &mut keeper, 40);
    assert_eq!(peers(&world), 1);
    let state = ask(&mut keeper, &token(), json!({"read": "state"}));
    assert_eq!(state["doc"]["state"]["devices"][0]["status"], "paused");
    assert!(!saved(&world).contains("State = paused"));
    refuse_saves(&world, None);
    later(&world, &mut keeper, 10);
    assert!(
        saved(&world).contains("State = paused"),
        "{}",
        saved(&world)
    );
    let live = ask(&mut keeper, &token(), json!({"read": "live"}));
    assert_eq!(live["doc"]["live"]["faults"], json!([]));
}

#[test]
fn what_the_engine_refuses_is_put_back_and_not_saved() {
    let (world, mut keeper) = plain();
    let sent = lock(&world.engine.sent).len();
    *lock(&world.engine.fail_at) = Some(sent + 1);
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(code(&reply), "not_applied");
    assert_eq!(reply["error"]["values"]["step"], "devices");
    assert_eq!(peers(&world), 2);
    assert!(!saved(&world).contains("# Name = phone"));
}

#[test]
fn a_step_that_is_refused_is_put_back_and_one_that_is_not_ready_is_saved_and_repaired() {
    let (world, mut keeper) = plain();
    *lock(&world.broken) = Some((Step::Forwarding, Kind::Refused));
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(reply["error"]["values"]["step"], "forwarding", "{reply}");
    assert!(!saved(&world).contains("# Name = phone"));

    *lock(&world.broken) = Some((Step::Routes, Kind::NotReady));
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(reply["written"]["faults"][0]["step"], "routes", "{reply}");
    assert!(saved(&world).contains("# Name = phone"));
    // Tried again, and gone once the machine takes it.
    *lock(&world.broken) = None;
    lock(&world.steps).clear();
    later(&world, &mut keeper, 31);
    assert!(lock(&world.steps).contains(&Step::Routes));
    assert_eq!(keeper.apply_all(), []);
}

#[test]
fn the_steps_go_in_the_order_of_the_locks_and_stop_at_a_guard_that_fails() {
    let (world, mut keeper) = plain();
    lock(&world.steps).clear();
    assert_eq!(keeper.apply_all(), []);
    assert_eq!(
        *lock(&world.steps),
        [
            Step::Guard,
            Step::Policy,
            Step::Link,
            Step::Address,
            Step::Routes,
            Step::OtherFirewalls,
            Step::Forwarding
        ]
    );
    *lock(&world.broken) = Some((Step::Guard, Kind::NotReady));
    lock(&world.steps).clear();
    assert_eq!(keeper.apply_all().len(), 1);
    assert_eq!(*lock(&world.steps), [Step::Guard]);
}

#[test]
fn an_interface_with_a_foreign_key_is_never_written_to() {
    let (world, mut keeper) = plain();
    for seen in lock(&world.engine.nets).values_mut() {
        seen.key = wgrest_core::tunnel::SecretKey::new([8; 32])
            .public()
            .unwrap();
    }
    let before = lock(&world.engine.sent).len();
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(code(&reply), "name_in_use");
    assert_eq!(lock(&world.engine.sent).len(), before);
}

#[test]
fn a_stopped_and_a_removed_network_lose_their_interface() {
    let (world, mut keeper) = plain();
    let reply = ask(&mut keeper, &token(), change(json!({"stop": "wg0"})));
    assert!(reply.get("written").is_some(), "{reply}");
    assert_eq!(*lock(&world.deleted), ["wg0"]);
}

#[test]
fn a_removed_network_stays_shut_until_its_interface_is_gone() {
    let (world, mut keeper) = plain();
    *lock(&world.stuck) = true;
    let act = change(json!({"remove_network": "wg0"}));
    let reply = ask_from(&mut keeper, &token(), act, "192.0.2.9", 1);
    assert!(reply.get("written").is_some(), "{reply}");
    let guard = lock(&world.guard).clone();
    assert!(
        guard.contains("iifname \"wg0\" ip saddr != @known4"),
        "{guard}"
    );
    *lock(&world.stuck) = false;
    keeper.apply_all();
    keeper.apply_all();
    let guard = lock(&world.guard).clone();
    assert!(!guard.contains("wg0"), "{guard}");
}

#[test]
fn a_new_password_ends_every_other_session_of_the_admin_and_not_the_askers() {
    let (_, mut keeper) = plain();
    let (own, other) = (session(&mut keeper), session(&mut keeper));
    let act = json!({"set_password": {"current": "contract-password", "new": "another-password"}});
    assert_eq!(ask(&mut keeper, &own, act), "done");
    let read = json!({"read": "state"});
    assert!(ask(&mut keeper, &own, read.clone()).get("doc").is_some());
    assert_eq!(code(&ask(&mut keeper, &other, read)), "login_needed");
}

// The page logged people out who changed something and then, at once, their password.
#[test]
fn a_new_password_keeps_the_asker_though_the_files_are_read_again_meanwhile() {
    let (world, mut keeper) = plain();
    let own = session(&mut keeper);
    *lock(&world.touched) = true;
    let act = json!({"set_password": {"current": "contract-password", "new": "another-password"}});
    assert_eq!(ask(&mut keeper, &own, act), "done");
    let read = json!({"read": "state"});
    let reply = ask(&mut keeper, &own, read);
    assert!(reply.get("doc").is_some(), "{reply}");
}

#[test]
fn the_address_that_devices_leave_from_is_told_when_the_card_shows_it() {
    let (world, mut keeper) = plain();
    for (card, told) in [
        ("203.0.113.5/24", json!("203.0.113.5")),
        ("192.168.1.20/24", Value::Null),
        ("100.72.0.9/10", Value::Null),
    ] {
        *lock(&world.uplink) = Some(card);
        let reply = ask(&mut keeper, &token(), json!({"read": "state"}));
        assert_eq!(
            reply["doc"]["state"]["server"]["leaves_from"], told,
            "{card}: {reply}"
        );
    }
}

#[test]
fn without_a_good_login_nothing_is_told_or_done() {
    let (_, mut keeper) = plain();
    for auth in [
        Value::Null,
        json!({"token": "wgr_wrong"}),
        json!({"session": "x"}),
    ] {
        let reply = ask(&mut keeper, &auth, json!({"read": "state"}));
        assert_eq!(code(&reply), "login_needed", "{auth}");
        let reply = ask(&mut keeper, &auth, add());
        assert_eq!(code(&reply), "login_needed", "{auth}");
    }
}

// A web process that is taken over could leave `via` out and be taken for the shell.
#[test]
fn what_only_the_shell_may_say_is_refused_on_the_socket_of_web() {
    let (_, mut keeper) = plain();
    let auth = format!(r#""auth":{{"token":"{TOKEN}"}}"#);
    let via = r#""via":{"https":true,"connection":1},"#;
    for line in [
        format!(r#"{{"id":1,{auth},"do":{{"read":"state"}}}}"#),
        format!(r#"{{"id":1,{via}{auth},"do":{{"backup":{{}}}}}}"#),
        format!(r#"{{"id":1,{via}{auth},"do":{{"admin_link":null}}}}"#),
        format!(
            r#"{{"id":1,{via}{auth},"do":{{"preset_password":{{"name":"eve","password":"a long password"}}}}}}"#
        ),
    ] {
        let answer = keeper.answer(serde_json::from_str(&line).unwrap()).reply;
        let answer = serde_json::to_value(answer).unwrap();
        assert_eq!(code(&answer), "bad_request", "{line}");
    }
}

#[test]
fn the_shell_presets_a_password_where_there_is_no_admin_and_makes_a_setup_link() {
    let mut files = files(false);
    files[1].1 = files[1].1.split("\n[Admin]").next().unwrap().to_owned();
    let world = world(&files);
    let mut keeper = keeper(&world);
    let line = r#"{"id":1,"do":{"preset_password":{"name":"june","password":"a long password"}}}"#;
    let reply = keeper.answer_shell(serde_json::from_str(line).unwrap());
    assert_eq!(reply.reply, Answer::Done);
    assert!(saved(&world).contains("# Setup = preset until"));
    let line = r#"{"id":2,"do":{"admin_link":null}}"#;
    let reply = keeper.answer_shell(serde_json::from_str(line).unwrap());
    let reply = serde_json::to_value(reply.reply).unwrap();
    let link = reply["written"]["admin"]["link"].as_str().unwrap();
    assert!(!saved(&world).contains(link), "only its hash is kept");
}

#[test]
fn a_preset_password_lasts_a_day_again_until_somebody_has_chosen_their_own() {
    let mut files = files(false);
    files[1].1 = files[1].1.split("\n[Admin]").next().unwrap().to_owned();
    let world = world(&files);
    let mut keeper = keeper(&world);
    let preset = |keeper: &mut Keeper, password: &str| {
        let line = format!(
            r#"{{"id":1,"do":{{"preset_password":{{"name":"june","password":"{password}"}}}}}}"#
        );
        keeper
            .answer_shell(serde_json::from_str(&line).unwrap())
            .reply
    };
    let login = |keeper: &mut Keeper, password: &str| {
        let act = json!({"login": {"name": "june", "password": password}});
        ask(keeper, &Value::Null, act)
    };
    assert_eq!(preset(&mut keeper, "the first password"), Answer::Done);
    later(&world, &mut keeper, 25 * 3600);
    assert_eq!(preset(&mut keeper, "the second password"), Answer::Done);
    assert_eq!(
        code(&login(&mut keeper, "the first password")),
        "login_wrong"
    );
    let reply = login(&mut keeper, "the second password");
    assert!(reply["choose"].is_string(), "{reply}");
    // Whoever stopped there logs in with the next one, and the link of the first login is dead.
    assert_eq!(preset(&mut keeper, "the third password"), Answer::Done);
    let again = login(&mut keeper, "the third password");
    let mut choose = |link: &Value| {
        let act =
            json!({"welcome": {"code": link, "name": "june", "password": "a password of her own"}});
        ask(&mut keeper, &Value::Null, act)
    };
    assert_eq!(code(&choose(&reply["choose"])), "link_gone");
    let chosen = choose(&again["choose"]);
    assert!(chosen["session"].is_object(), "{chosen}");
    let before = saved(&world);
    assert_eq!(preset(&mut keeper, "the fourth password"), Answer::Done);
    assert_eq!(saved(&world), before);
}

#[test]
fn a_change_of_the_port_is_kept_only_from_a_newer_connection() {
    let (world, mut keeper) = plain();
    let reply = ask_from(&mut keeper, &token(), port(51999), PHONE, 4);
    let id = reply["written"]["confirm"]["id"].clone();
    assert!(id.is_u64(), "{reply}");
    assert_eq!(kernel_port(&world), 51999);
    assert!(!saved(&world).contains("51999"), "not saved yet");
    // Two changes at once.
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(code(&reply), "change_pending");
    let confirm = json!({"confirm": {"id": id}});
    let reply = ask_from(&mut keeper, &token(), confirm.clone(), PHONE, 4);
    assert_eq!(code(&reply), "confirm_gone");
    let reply = ask_from(&mut keeper, &token(), confirm, PHONE, 5);
    assert_eq!(reply["written"]["confirm"], Value::Null, "{reply}");
    assert!(saved(&world).contains("51999"));
    later(&world, &mut keeper, 120);
    assert_eq!(kernel_port(&world), 51999);
}

#[test]
fn a_risky_change_that_nobody_keeps_is_undone_also_after_a_crash_and_on_a_full_disk() {
    let (world, mut keeper) = plain();
    let reply = ask_from(&mut keeper, &token(), port(51999), PHONE, 1);
    let id = reply["written"]["confirm"]["id"].clone();
    later(&world, &mut keeper, 61);
    assert_eq!(kernel_port(&world), 51820);
    let confirm = json!({"confirm": {"id": id}});
    let reply = ask_from(&mut keeper, &token(), confirm, PHONE, 2);
    assert_eq!(code(&reply), "confirm_gone");

    // A crash in the 60 s: what starts again reads the old state.
    ask_from(&mut keeper, &token(), port(51999), PHONE, 1);
    drop(keeper);
    let mut keeper = keeper_again(&world);
    assert_eq!(kernel_port(&world), 51820);

    // A full disk cannot keep it, and cannot keep it alive either.
    let reply = ask_from(&mut keeper, &token(), port(51999), PHONE, 1);
    let id = reply["written"]["confirm"]["id"].clone();
    refuse_saves(&world, Some(StoreError::DiskFull));
    let confirm = json!({"confirm": {"id": id}});
    let reply = ask_from(&mut keeper, &token(), confirm, PHONE, 2);
    assert_eq!(code(&reply), "disk_full");
    later(&world, &mut keeper, 61);
    assert_eq!(kernel_port(&world), 51820);
}

/// On a router the zone and the port rule are made from what is written, so a risky change is
/// written at once, with a copy to go back to.
#[test]
fn a_router_writes_a_risky_change_before_it_is_kept_and_takes_it_back() {
    for keep in [false, true] {
        let (world, mut keeper) = plain();
        *lock(&world.router) = true;
        let reply = ask_from(&mut keeper, &token(), port(51999), "192.0.2.9", 1);
        let id = reply["written"]["confirm"]["id"].clone();
        assert!(id.is_u64(), "{reply}");
        assert!(saved(&world).contains("51999"));
        assert_eq!(*lock(&world.holds), [true]);
        if keep {
            let act = json!({"confirm": {"id": id}});
            let reply = ask_from(&mut keeper, &token(), act, "192.0.2.9", 2);
            assert!(reply.get("written").is_some(), "{reply}");
        }
        later(&world, &mut keeper, 61);
        assert_eq!(saved(&world).contains("51999"), keep);
        assert_eq!(*lock(&world.holds), [true, false]);
        assert_eq!(kernel_port(&world) == 51999, keep);
    }
}

fn keeper_again(world: &Arc<World>) -> Keeper {
    keeper(world)
}

#[test]
fn the_keeper_that_starts_again_still_knows_its_sessions() {
    let world = world(&files(false));
    let dir = folder();
    let mut keeper = Keeper::start(parts(&world, &dir, 60)).unwrap();
    let auth = session(&mut keeper);
    drop(keeper);
    let mut keeper = Keeper::start(parts(&world, &dir, 60)).unwrap();
    let reply = ask(&mut keeper, &auth, json!({"read": "state"}));
    assert!(reply.get("doc").is_some(), "{reply}");
}

#[test]
fn a_password_typed_long_ago_makes_no_admin() {
    let (world, mut keeper) = plain();
    let auth = session(&mut keeper);
    later(&world, &mut keeper, 16 * 60);
    let add_admin = change(json!({"add_admin": {"name": "eve"}}));
    let reply = ask(&mut keeper, &auth, add_admin);
    assert_eq!(code(&reply), "password_again");
    let reply = ask(&mut keeper, &auth, add());
    assert!(reply.get("written").is_some(), "{reply}");
}

#[test]
fn a_removed_admins_open_stream_ends_in_the_same_step() {
    let (_, mut keeper) = plain();
    let rosa = session(&mut keeper);
    let add_admin = change(json!({"add_admin": {"name": "eve"}}));
    let reply = ask(&mut keeper, &rosa, add_admin);
    let link = reply["written"]["admin"]["link"].clone();
    let welcome = json!({"welcome": {"code": link, "name": "eve", "password": "a long password"}});
    let reply = ask(&mut keeper, &Value::Null, welcome);
    let eve = json!({"session": reply["session"]["session"]});
    let watch = keeper.answer(web(50, &eve, json!({"watch": "live"}), OUTSIDE, 1));
    assert!(matches!(watch.reply, Answer::Doc(_)));
    let reply = ask(&mut keeper, &rosa, change(json!({"remove_admin": "eve"})));
    assert!(reply.get("written").is_some(), "{reply}");
    let pushed = keeper.next_line();
    assert_eq!(pushed.id, 50);
    let pushed = serde_json::to_value(pushed.reply).unwrap();
    assert_eq!(code(&pushed), "login_needed");
    let reply = ask(&mut keeper, &eve, json!({"read": "state"}));
    assert_eq!(code(&reply), "login_needed");
}

#[test]
fn a_date_that_passed_ends_the_device_only_with_a_clock_that_can_be_trusted() {
    let (world, mut keeper) = plain();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let edit = change(json!({"edit_device": {"id": "p3x8c1va", "etag": "*",
        "edit": {"ends": now + 100}}}));
    let reply = ask(&mut keeper, &token(), edit);
    assert!(reply.get("written").is_some(), "{reply}");
    *lock(&world.unsure) = true;
    // Far past the newest known time: nothing is ended.
    later(&world, &mut keeper, 400 * 24 * 3600);
    assert_eq!(peers(&world), 2);
    let live = ask(&mut keeper, &token(), json!({"read": "live"}));
    assert_eq!(live["doc"]["live"]["faults"][0]["code"], "clock_unsure");
    *lock(&world.unsure) = false;
    later(&world, &mut keeper, 10);
    assert_eq!(peers(&world), 1);
    assert!(saved(&world).contains("State = ended"));
}

#[test]
fn an_engine_that_hangs_holds_no_login_up_and_is_started_again() {
    let (world, mut keeper) = plain();
    *lock(&world.forestvpn) = ForestVpnCtx {
        engine: true,
        ..ForestVpnCtx::default()
    };
    let fvpnq = change(json!({"add_network": {"engine": "fvpnq"}}));
    let reply = ask(&mut keeper, &token(), fvpnq);
    let name = reply["written"]["network"]["name"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(lock(&world.text.nets).len(), 1, "{name}: {reply}");
    *lock(&world.hang) = true;
    later(&world, &mut keeper, 20);
    assert!(session(&mut keeper)["session"].is_string());
    std::thread::sleep(std::time::Duration::from_millis(2500));
    ask(&mut keeper, &token(), json!({"read": "live"}));
    lock(&world.units).clear();
    later(&world, &mut keeper, 40);
    // The unit is stopped, and the run that follows starts it again.
    let unit = format!("wgrest-fv@{name}.service");
    let units = lock(&world.units).clone();
    let again = [format!("stop {unit}"), format!("ensure {unit}")];
    assert!(units.windows(2).any(|w| w == again), "{units:?}");
    assert!(session(&mut keeper)["session"].is_string());
}

/// The count takes a program of its own, which costs more than the rest of the time at rest.
#[test]
fn while_nobody_looks_the_packets_at_the_ports_are_counted_once_a_minute() {
    let (world, mut keeper) = plain();
    later(&world, &mut keeper, 60);
    let before = world.counted.load(Ordering::Relaxed);
    for _ in 0..12 {
        later(&world, &mut keeper, 10);
    }
    let counts = world.counted.load(Ordering::Relaxed) - before;
    assert!((1..=3).contains(&counts), "{counts} counts in two minutes");
}

/// Each change loads the table anew, and with it the count starts at 0.
#[test]
fn packets_that_come_after_the_table_was_loaded_again_are_seen() {
    let (world, mut keeper) = plain();
    let mut arrived = |packets| {
        world.packets.store(packets, Ordering::Relaxed);
        later(&world, &mut keeper, 60);
        let live = ask(&mut keeper, &token(), json!({"read": "live"}));
        live["doc"]["live"]["arrived"]["wg0"].as_u64()
    };
    let first = arrived(500);
    assert!(first.is_some());
    assert_eq!(arrived(500), first);
    assert!(arrived(20) > first);
}

/// The keeper over real files, to see edits that others make.
fn on_files(world: &Arc<World>, root: &Path) -> Keeper {
    let mut parts = parts(world, &root.join("keeper"), 60);
    parts.store = Box::new(FileStore::at(root));
    let mut keeper = Keeper::start(parts).unwrap();
    assert_eq!(keeper.apply_all(), []);
    keeper
}

fn root() -> std::path::PathBuf {
    let root = folder();
    for (name, text) in files(false) {
        let dir = if name.starts_with("wireguard") {
            "etc"
        } else {
            "etc/wgrest"
        };
        let path = root.join(dir).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

#[test]
fn an_edit_from_outside_is_shown_and_not_applied_until_it_is_taken_or_undone() {
    let world = world(&files(false));
    let root = root();
    let mut keeper = on_files(&world, &root);
    let path = root.join("etc/wireguard/wg0.conf");
    let accepted = std::fs::read_to_string(&path).unwrap();
    let edited = accepted
        .split("\n[Peer]\n# Id = p3x8c1va")
        .next()
        .unwrap()
        .to_owned();
    for (on_disk, apply) in [(&edited, false), (&edited, true)] {
        std::fs::write(&path, on_disk).unwrap();
        later(&world, &mut keeper, 6);
        assert_eq!(peers(&world), 2, "shown, not applied");
        let live = ask(&mut keeper, &token(), json!({"read": "live"}));
        let changed = &live["doc"]["live"]["changed"][0];
        assert_eq!(changed["file"], "wg0", "{live}");
        assert_eq!(changed["edits"][0]["kind"], "device_removed", "{live}");
        // Meanwhile the network takes no change of its own.
        let sent = lock(&world.engine.sent).len();
        let reply = ask(&mut keeper, &token(), pause());
        assert_eq!(code(&reply), "changed_on_disk");
        assert_eq!(lock(&world.engine.sent).len(), sent, "nothing was tried");
        let file = ask(&mut keeper, &token(), json!({"read": {"file": "wg0"}}));
        let seen = file["doc"]["file"]["seen"].clone();
        let what = if apply { "apply" } else { "undo" };
        let decide = json!({ what: {"file": "wg0", "seen": seen} });
        let reply = ask(&mut keeper, &token(), decide);
        assert!(reply.get("written").is_some(), "{what}: {reply}");
        let now = std::fs::read_to_string(&path).unwrap();
        assert_eq!(now == accepted, !apply, "{now}");
        assert_eq!(peers(&world), if apply { 1 } else { 2 });
    }
}

#[test]
fn a_file_that_cannot_be_read_or_is_deleted_leaves_the_network_running() {
    let world = world(&files(false));
    let root = root();
    let mut keeper = on_files(&world, &root);
    let path = root.join("etc/wireguard/wg0.conf");
    std::fs::write(&path, "[Interface]\n# Adopted = none\nnonsense\n").unwrap();
    later(&world, &mut keeper, 6);
    let live = ask(&mut keeper, &token(), json!({"read": "live"}));
    let broken = &live["doc"]["live"]["changed"][0]["broken"];
    assert_eq!(broken["code"], "file_invalid", "{live}");
    assert_eq!(peers(&world), 2);
    std::fs::remove_file(&path).unwrap();
    later(&world, &mut keeper, 6);
    let file = ask(&mut keeper, &token(), json!({"read": {"file": "wg0"}}));
    assert_eq!(file["doc"]["file"]["seen"], Value::Null, "{file}");
    assert_eq!(peers(&world), 2);
    // After a restart it still runs from the accepted copy, and Undo brings the file back.
    drop(keeper);
    let mut keeper = on_files(&world, &root);
    assert_eq!(peers(&world), 2);
    let zero = "0".repeat(64);
    let undo = json!({"undo": {"file": "wg0", "seen": zero}});
    let reply = ask(&mut keeper, &token(), undo);
    assert!(reply.get("written").is_some(), "{reply}");
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("Blue laptop"));
}

#[test]
fn settings_edited_by_hand_are_read_again() {
    let world = world(&files(false));
    let root = root();
    let mut keeper = on_files(&world, &root);
    let path = root.join("etc/wgrest/wgrest.conf");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("vpn.example.net\n# Cert", "new.example.net\n# Cert"),
    )
    .unwrap();
    later(&world, &mut keeper, 6);
    let state = ask(&mut keeper, &token(), json!({"read": "state"}));
    assert_eq!(
        state["doc"]["state"]["server"]["address"],
        "new.example.net"
    );
}

#[test]
fn a_network_is_made_from_its_file_as_it_is_after_a_reboot() {
    let world = world(&files(false));
    let root = root();
    let mut keeper = on_files(&world, &root);
    ask(&mut keeper, &token(), add());
    drop(keeper);
    let path = root.join("etc/wireguard/wg0.conf");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("ListenPort = 51820", "ListenPort = 51825"),
    )
    .unwrap();
    // No interface is left after a reboot.
    lock(&world.engine.nets).clear();
    let _keeper = on_files(&world, &root);
    assert_eq!(kernel_port(&world), 51825);
}

#[test]
fn no_key_hash_or_address_is_in_any_answer_or_log_line() {
    let world = world(&files(false));
    let dir = folder();
    let mut keeper = Keeper::start(parts(&world, &dir, 60)).unwrap();
    let auth = session(&mut keeper);
    let mut said = String::new();
    for act in [
        add(),
        pause(),
        change(json!({"add_admin": {"name": "eve"}})),
        json!({"read": "state"}),
        json!({"read": "live"}),
        json!({"read": {"network_file": "wg0"}}),
        json!({"read": "files"}),
        json!({"read": "log"}),
        json!({"read": {"device_file": {"device": "k7m2q9x4", "client": "wireguard"}}}),
    ] {
        said += &ask(&mut keeper, &auth, act).to_string();
    }
    let secrets = [
        "SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTY",
        "pbkdf2",
        "f06dc59048fc895a",
    ];
    for secret in secrets {
        assert!(!said.contains(secret), "{secret} in {said}");
    }
    let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
    assert!(
        log.contains("device_paused") && !log.contains(OUTSIDE),
        "{log}"
    );
}

#[test]
fn a_backup_is_restored_as_a_risky_change() {
    let (world, mut keeper) = plain();
    let auth = session(&mut keeper);
    let ask_backup = json!({"backup": {"passphrase": "a long passphrase"}});
    let backup = ask(&mut keeper, &auth, ask_backup)["backup"].clone();
    ask(&mut keeper, &auth, add());
    let restore = json!({"restore": {"passphrase": "a long passphrase", "file": backup}});
    let reply = ask(&mut keeper, &auth, restore);
    let id = reply["written"]["confirm"]["id"].clone();
    assert!(id.is_u64(), "{reply}");
    assert_eq!(reply["written"]["restored"]["devices"], 2);
    assert_eq!(peers(&world), 2);
    // The login that asked stays good until the restore is kept.
    let confirm = json!({"confirm": {"id": id}});
    let reply = ask_from(&mut keeper, &auth, confirm, OUTSIDE, 2);
    assert_eq!(reply["written"]["confirm"], Value::Null, "{reply}");
    assert!(!saved(&world).contains("# Name = phone"));
}

#[test]
fn a_kernel_without_ipv6_is_told_and_the_setting_stays() {
    let (world, mut keeper) = plain();
    for none in [false, true] {
        *lock(&world.no_six) = none;
        let reply = ask(&mut keeper, &token(), json!({"read": "state"}));
        let server = &reply["doc"]["state"]["server"];
        assert_eq!(server["no_ipv6"], none, "{reply}");
        assert_eq!(server["ipv6"], true, "{reply}");
    }
}

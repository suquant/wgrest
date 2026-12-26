//! What the keeper does when something breaks, hangs, is cut or is not what it says.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};
use wgrest_core::model::Secret;
use wgrest_core::tunnel::{base64_key, Op, SecretKey};
use wgrest_core::wire::{Answer, ForestVpnCtx, Kind, Step};
use wgrest_doubles::lock;
use wgrest_host::keeper::Keeper;
use wgrest_host::seams::{Engine, StoreError};
use wgrest_host::store_files::FileStore;

use support::{
    ask, ask_from, change, code, files, folder, keeper, later, parts, public, saved, session,
    token, until, web, world, World, OUTSIDE,
};

fn pause() -> Value {
    change(json!({"pause": {"device": "k7m2q9x4"}}))
}

fn peers(world: &World) -> usize {
    let nets = lock(&world.engine.nets);
    let wg0 = nets.get(&"wg0".parse().unwrap());
    wg0.map_or(0, |seen| seen.peers.len())
}

fn plain() -> (Arc<World>, Keeper) {
    let world = world(&files(false));
    let keeper = keeper(&world);
    (world, keeper)
}

fn live(keeper: &mut Keeper) -> Value {
    ask(keeper, &token(), json!({"read": "live"}))["doc"]["live"].clone()
}

/// A keeper that finds what the last one left in `/run`.
fn in_folder(world: &Arc<World>, dir: &Path) -> Keeper {
    let mut keeper = Keeper::start(parts(world, dir, 60)).unwrap();
    keeper.apply_all();
    keeper
}

fn engine(world: &World) {
    *lock(&world.forestvpn) = ForestVpnCtx {
        engine: true,
        linked: true,
        apps_possible: true,
        ..ForestVpnCtx::default()
    };
}

fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn ends(keeper: &mut Keeper, at: u64) {
    let edit = json!({"id": "p3x8c1va", "etag": "*", "edit": {"ends": at}});
    let reply = ask(keeper, &token(), change(json!({ "edit_device": edit })));
    assert!(reply.get("written").is_some(), "{reply}");
}

// Without a note of the new key the interface would be a stranger's for ever.
#[test]
fn a_crash_after_a_restore_with_another_key_ends_in_the_old_state() {
    let mut other = files(false);
    let old_key = other[0]
        .1
        .lines()
        .find_map(|l| l.strip_prefix("PrivateKey = "))
        .unwrap()
        .to_owned();
    other[0].1 = other[0].1.replace(&old_key, &base64_key(&[5; 32]));
    let mut there = keeper(&world(&other));
    let auth = session(&mut there);
    let backup = json!({"backup": {"passphrase": "a long passphrase"}});
    let backup = ask(&mut there, &auth, backup)["backup"].clone();

    let (world, dir) = (world(&files(false)), folder());
    let mut keeper = in_folder(&world, &dir);
    let key = |world: &World| lock(&world.engine.nets)[&"wg0".parse().unwrap()].key;
    let old = key(&world);
    let auth = session(&mut keeper);
    let restore = json!({"restore": {"passphrase": "a long passphrase", "file": backup}});
    let reply = ask(&mut keeper, &auth, restore);
    assert!(reply["written"]["confirm"]["id"].is_u64(), "{reply}");
    assert_eq!(key(&world), SecretKey::new([5; 32]).public().unwrap());
    drop(keeper);
    let mut keeper = Keeper::start(parts(&world, &dir, 60)).unwrap();
    assert_eq!(keeper.apply_all(), []);
    assert_eq!(key(&world), old);
}

#[test]
fn a_network_that_was_not_saved_before_a_crash_loses_its_interface() {
    let (world, dir) = (world(&files(false)), folder());
    let mut keeper = in_folder(&world, &dir);
    let before = saved(&world);
    let reply = ask(&mut keeper, &token(), change(json!({"add_network": {}})));
    let name = reply["written"]["network"]["name"].as_str().unwrap();
    drop(keeper);
    // The machine took it, the disk never did.
    let mut disk = lock(&world.disk);
    let store = &mut disk.as_mut().unwrap().store;
    let added = format!("wireguard/{name}.conf").parse().unwrap();
    assert!(store.files.files.remove(&added).is_some());
    drop(disk);
    assert_eq!(saved(&world), before);
    in_folder(&world, &dir);
    assert_eq!(*lock(&world.deleted), [name]);
}

// On a router the owner takes a device out in the router's own page while our change waits.
#[test]
fn an_edit_from_outside_while_a_change_waits_counts_once_it_is_kept() {
    let (world, mut keeper) = plain();
    *lock(&world.router) = true;
    let written = port(&mut keeper, 51999, true);
    assert_eq!(peers(&world), 2);
    {
        let mut disk = lock(&world.disk);
        let files = &mut disk.as_mut().unwrap().store.files.files;
        let wg0 = files.get_mut(&"wireguard/wg0.conf".parse().unwrap());
        let wg0 = wg0.unwrap();
        let text = wg0.expose().to_owned();
        let (without_last, _) = text.rsplit_once("[Peer]").unwrap();
        *wg0 = Secret::new(without_last.to_owned());
    }
    later(&world, &mut keeper, 6);
    let confirm = json!({"confirm": {"id": written["confirm"]["id"]}});
    let reply = ask_from(&mut keeper, &token(), confirm, "10.86.12.2", 2);
    assert!(reply.get("written").is_some(), "{reply}");
    assert_eq!(peers(&world), 1);
}

#[test]
fn a_pause_cuts_the_device_also_while_the_guard_cannot_be_loaded() {
    let (world, mut keeper) = plain();
    *lock(&world.broken) = Some((Step::Guard, Kind::NotReady));
    let reply = ask(&mut keeper, &token(), pause());
    assert!(reply.get("written").is_some(), "{reply}");
    assert_eq!(peers(&world), 1);
}

#[test]
fn a_pause_is_not_held_up_by_what_was_refused_before() {
    let (world, mut keeper) = plain();
    *lock(&world.broken) = Some((Step::OtherFirewalls, Kind::Refused));
    *lock(&world.broken_on) = Some("wg0".parse().unwrap());
    keeper.apply_all();
    let reply = ask(&mut keeper, &token(), pause());
    assert!(reply.get("written").is_some(), "{reply}");
    assert_eq!(peers(&world), 1);
}

#[test]
fn a_pause_that_no_disk_took_outlives_a_blind_moment_and_a_restart() {
    let (world, dir) = (world(&files(false)), folder());
    let mut keeper = in_folder(&world, &dir);
    lock(&world.disk).as_mut().unwrap().store.refuse = Some(StoreError::DiskFull);
    ask(&mut keeper, &token(), pause());
    assert_eq!(peers(&world), 1);
    let port = json!({"edit_network": {"name": "wg0", "etag": "*", "edit": {"port": 51999}}});
    let reply = ask_from(&mut keeper, &token(), change(port), "10.86.12.3", 1);
    assert!(reply["written"]["confirm"]["id"].is_u64(), "{reply}");
    // The clock of that change runs out while the machine cannot be read.
    *lock(&world.blind) = true;
    later(&world, &mut keeper, 61);
    *lock(&world.blind) = false;
    later(&world, &mut keeper, 31);
    assert_eq!(peers(&world), 1);
    drop(keeper);
    let mut keeper = in_folder(&world, &dir);
    assert_eq!(peers(&world), 1);
    lock(&world.disk).as_mut().unwrap().store.refuse = None;
    later(&world, &mut keeper, 10);
    assert!(saved(&world).contains("State = paused"));
}

fn on_files(world: &Arc<World>) -> (std::path::PathBuf, Keeper) {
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
    let mut parts = parts(world, &root.join("keeper"), 60);
    parts.store = Box::new(FileStore::at(&root));
    let mut keeper = Keeper::start(parts).unwrap();
    assert_eq!(keeper.apply_all(), []);
    (root, keeper)
}

#[test]
fn a_device_past_its_date_is_out_also_when_its_file_cannot_be_written() {
    let world = world(&files(false));
    let (root, mut keeper) = on_files(&world);
    ends(&mut keeper, wall() + 100);
    // An edit that nobody has decided on: no change of ours is written over it.
    let path = root.join("etc/wireguard/wg0.conf");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{text}# by hand\n")).unwrap();
    later(&world, &mut keeper, 101);
    later(&world, &mut keeper, 31);
    assert_eq!(peers(&world), 1);
    assert!(!std::fs::read_to_string(&path)
        .unwrap()
        .contains("State = ended"));
}

#[test]
fn settings_that_cannot_be_read_are_said() {
    let world = world(&files(false));
    let (root, mut keeper) = on_files(&world);
    let path = root.join("etc/wgrest/wgrest.conf");
    let good = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        good.replace("# Address = ", "# Address = not an address "),
    )
    .unwrap();
    later(&world, &mut keeper, 6);
    let fault = live(&mut keeper)["faults"][0].clone();
    assert_eq!(fault["code"], "file_invalid", "{fault}");
    assert_eq!(fault["values"]["file"], "wgrest.conf", "{fault}");
    // Another file is written meanwhile, and the word stays.
    let reply = ask(&mut keeper, &token(), pause());
    assert!(reply.get("written").is_some(), "{reply}");
    later(&world, &mut keeper, 6);
    assert_eq!(live(&mut keeper)["faults"][0]["code"], "file_invalid");
    std::fs::write(&path, good).unwrap();
    later(&world, &mut keeper, 6);
    assert_eq!(live(&mut keeper)["faults"], json!([]));
}

#[test]
fn a_line_of_the_log_from_a_wrong_clock_makes_no_time_true() {
    let (world, dir) = (world(&files(false)), folder());
    let mut keeper = in_folder(&world, &dir);
    ends(&mut keeper, wall() + 100);
    *lock(&world.unsure) = true;
    later(&world, &mut keeper, 60 * 365 * 24 * 3600);
    ask(&mut keeper, &token(), pause());
    assert_eq!(peers(&world), 1);
    drop(keeper);
    let mut keeper = in_folder(&world, &dir);
    keeper.tick();
    assert_eq!(peers(&world), 1, "ended by a clock that is wrong");
    assert_eq!(live(&mut keeper)["faults"][0]["code"], "clock_unsure");
}

#[test]
fn a_device_that_another_program_keeps_removing_is_not_written_for_ever() {
    let (world, mut keeper) = plain();
    let puts = |world: &World| {
        let sent = lock(&world.engine.sent);
        let ours = |op: &&Op| matches!(op, Op::Put(p) if p.allowed.len() > 1);
        sent.iter().filter(ours).count()
    };
    let before = puts(&world);
    let drop_one = |world: &World| {
        let mut nets = lock(&world.engine.nets);
        nets.get_mut(&"wg0".parse().unwrap()).unwrap().peers.clear();
    };
    let mut said = false;
    let stranger = SecretKey::new([66; 32]).public().unwrap();
    for _ in 0..12 {
        drop_one(&world);
        // It adds one of its own as well, which never stays.
        let mut other = wgrest_core::tunnel::Peer {
            key: stranger,
            shared: None,
            allowed: Vec::new(),
            endpoint: None,
            keepalive: 0,
        };
        let wg0 = "wg0".parse().unwrap();
        other.allowed.push("10.86.12.99/32".parse().unwrap());
        world.engine.send(&wg0, &[Op::Put(other)]).unwrap();
        later(&world, &mut keeper, 31);
        let nets = lock(&world.engine.nets);
        assert!(nets[&wg0].peers.iter().all(|p| p.peer.key != stranger));
        drop(nets);
        said |= live(&mut keeper)["faults"][0]["code"] == "kept_removing";
    }
    assert!(said);
    let written = (puts(&world) - before) / 2;
    assert!((5..12).contains(&written), "{written}");
    // A change of ours does not wait, and neither does a pause.
    drop_one(&world);
    ask(&mut keeper, &token(), pause());
    assert_eq!(peers(&world), 1);
}

#[test]
fn a_foreign_exit_interface_is_left_alone() {
    let (world, mut keeper) = plain();
    let file = "[Interface]\nPrivateKey = KCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkc=\nAddress = 10.64.0.2/32\n[Peer]\nPublicKey = SGVsbG8gdGhpcyBpcyBub3QgYSByZWFsIGtleSAxMjM=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.7:51820\n";
    let exit = json!({"add_exit": {"file": {"name": "provider", "file": file,
        "when_down": "block", "devices": []}}});
    let reply = ask(&mut keeper, &token(), change(exit));
    assert!(reply.get("written").is_some(), "{reply}");
    let name = "wgx7101".parse().unwrap();
    lock(&world.engine.nets).get_mut(&name).unwrap().key =
        SecretKey::new([99; 32]).public().unwrap();
    let faults = keeper.apply_all();
    assert_eq!(faults.len(), 1, "{faults:?}");
    // An interface that the step of the links does not name is one that it removes.
    assert!(lock(&world.links).contains(&"wgx7101".to_owned()));
}

#[test]
fn a_network_changes_its_engine_and_back() {
    let (world, mut keeper) = plain();
    engine(&world);
    let to = |engine: &str| {
        let edit = json!({"name": "wg0", "etag": "*", "edit": {"engine": engine}});
        change(json!({ "edit_network": edit }))
    };
    let reply = ask(&mut keeper, &token(), to("fvpnq"));
    assert!(reply.get("written").is_some(), "{reply}");
    // `fv run` cannot make an interface that the kernel still has.
    assert_eq!(*lock(&world.deleted), ["wg0"]);
    assert_eq!(lock(&world.text.nets).len(), 1);
    lock(&world.units).clear();
    let reply = ask(&mut keeper, &token(), to("wireguard"));
    assert!(reply.get("written").is_some(), "{reply}");
    assert_eq!(*lock(&world.units), ["stop wgrest-fv@wg0.service"]);
    assert_eq!(peers(&world), 2);
}

#[test]
fn a_new_engine_that_nothing_uses_stays_and_one_that_carries_nothing_goes() {
    for used in [false, true] {
        let (world, mut keeper) = plain();
        let auth = session(&mut keeper);
        engine(&world);
        if used {
            let fvpnq = change(json!({"add_network": {"engine": "fvpnq"}}));
            let reply = ask(&mut keeper, &token(), fvpnq);
            assert!(reply.get("written").is_some(), "{reply}");
        }
        assert_eq!(ask(&mut keeper, &auth, json!("engine_install")), "done");
        *lock(&world.hang) = used;
        for _ in 0..4 {
            later(&world, &mut keeper, 16);
            std::thread::sleep(std::time::Duration::from_millis(2100 * u64::from(used)));
            live(&mut keeper);
        }
        let back = lock(&world.order).contains(&"engine_back".to_owned());
        assert_eq!(back, used);
    }
}

#[test]
fn an_engine_is_not_installed_while_a_change_waits() {
    let (world, mut keeper) = plain();
    let auth = session(&mut keeper);
    let port = json!({"edit_network": {"name": "wg0", "etag": "*", "edit": {"port": 51999}}});
    ask_from(&mut keeper, &token(), change(port), "10.86.12.3", 1);
    let reply = ask(&mut keeper, &auth, json!("engine_install"));
    assert_eq!(code(&reply), "change_pending");
    assert!(!lock(&world.forestvpn).engine);
}

#[test]
fn a_key_in_a_comment_of_a_file_is_hidden_too() {
    let mut files = files(false);
    let old = base64_key(&[44; 32]);
    files[0].1 += &format!("# old PrivateKey = {old}\n#PresharedKey={old}\n");
    let mut keeper = keeper(&world(&files));
    let reply = ask(
        &mut keeper,
        &token(),
        json!({"read": {"network_file": "wg0"}}),
    );
    let text = reply["doc"]["network_file"].as_str().unwrap();
    assert!(text.contains("# old PrivateKey = (hidden)"), "{text}");
    assert!(!text.contains(&old), "{text}");
}

#[test]
fn a_server_removed_in_the_app_is_said_and_nothing_is_switched() {
    let (world, mut keeper) = plain();
    engine(&world);
    let on = change(json!({"forestvpn_apps": {"on": true, "spend_connection": true}}));
    ask(&mut keeper, &token(), on);
    until(&mut keeper, |k| live(k)["apps"]["state"] == "on");
    lock(&world.forestvpn).linked = false;
    later(&world, &mut keeper, 11);
    until(&mut keeper, |k| live(k)["apps"]["state"] == "unlinked");
    assert!(saved(&world).contains("ForestVPNApps = on"));
    assert!(lock(&world.supervisor.running).contains("wgrest-exit.service"));
}

#[test]
fn every_message_asks_for_its_login() {
    let (_, mut keeper) = plain();
    let zero = "0".repeat(64);
    let device = |act: &str| change(json!({ act: {"device": "k7m2q9x4"} }));
    let old = session(&mut keeper);
    let fresh = [
        change(json!({"add_admin": {"name": "eve"}})),
        change(json!({"remove_admin": "rosa"})),
        change(json!({"add_token": {"name": "eve", "kind": "all"}})),
        change(json!({"remove_token": "test"})),
        json!({"drop_two_step": {"code": "123456"}}),
        json!({"backup": {"passphrase": "a long passphrase"}}),
        json!({"restore": {"passphrase": "a long passphrase", "file": "x"}}),
        json!("engine_install"),
        json!("engine_remove"),
    ];
    let logged_in = [
        device("pause"),
        device("resume"),
        device("remove"),
        json!({"read": "state"}),
        json!({"read": "live"}),
        json!({"read": "log"}),
        json!({"read": "report"}),
        json!({"read": "files"}),
        json!({"read": "engine"}),
        json!({"read": "locations"}),
        json!({"read": {"network_file": "wg0"}}),
        json!({"watch": "live"}),
        json!({"confirm": {"id": 1}}),
        json!({"check": {}}),
        json!({"fix": {"step": "nat"}}),
        json!({"adopt": {"file": "wg1", "seen_commands": []}}),
        json!({"apply": {"file": "wg0", "seen": zero}}),
        json!({"undo": {"file": "wg0", "seen": zero}}),
        json!({"set_password": {"current": "contract-password", "new": "another-password"}}),
        json!({"set_two_step": {"secret": "JBSWY3DPEHPK3PXP", "code": "123456"}}),
        json!({"forestvpn": "pair"}),
        json!({"forestvpn": "unlink"}),
        json!("logout"),
        json!("metrics"),
    ];
    for act in fresh.iter().chain(&logged_in) {
        for auth in [Value::Null, json!({"session": "x"})] {
            let reply = ask(&mut keeper, &auth, act.clone());
            assert_eq!(code(&reply), "login_needed", "{act}");
        }
    }
    // A token never typed a password.
    for act in fresh {
        let reply = ask(&mut keeper, &token(), act.clone());
        assert_eq!(code(&reply), "password_again", "{act}");
    }
    assert!(ask(&mut keeper, &old, json!({"read": "state"}))
        .get("doc")
        .is_some());
    assert_eq!(
        ask_from(&mut keeper, &token(), json!("hello"), OUTSIDE, 1)["hello"]["version"],
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn up_makes_the_tunnels_once_and_leaves_them_to_a_keeper_that_runs() {
    let (world, dir) = (world(&files(false)), folder());
    let run = dir.join("run");
    std::fs::create_dir_all(&run).unwrap();
    let keeps = wgrest_host::sys::try_lock(&run.join("lock")).unwrap();
    assert!(keeps.is_some());
    assert_eq!(wgrest_host::keeper::up(parts(&world, &dir, 60)), Ok(()));
    assert_eq!(peers(&world), 0);
    drop(keeps);
    assert_eq!(wgrest_host::keeper::up(parts(&world, &dir, 60)), Ok(()));
    assert_eq!(peers(&world), 2);
}

// It ran before wgrest came, so it goes on whatever becomes of the adoption.
#[test]
fn an_adoption_that_is_not_saved_leaves_the_interface_as_it_was() {
    for crash in [false, true] {
        let (world, dir) = (world(&files(false)), folder());
        let wg1 = "wg1".parse().unwrap();
        lock(&world.disk).as_mut().unwrap().store.found = vec![(wg1, Some(support::stranger()))];
        let wg1 = "wg1".parse().unwrap();
        let key = Op::Key(SecretKey::new([77; 32]));
        world.engine.send(&wg1, &[key, Op::Port(51900)]).unwrap();
        let mut keeper = in_folder(&world, &dir);
        let before = saved(&world);
        if !crash {
            lock(&world.disk).as_mut().unwrap().store.refuse = Some(StoreError::DiskFull);
        }
        let commands = json!(["PostUp = iptables -A FORWARD"]);
        let adopt = json!({"adopt": {"file": "wg1", "seen_commands": commands}});
        let reply = ask(&mut keeper, &token(), adopt);
        if crash {
            assert!(reply.get("written").is_some(), "{reply}");
            drop(keeper);
            let mut disk = lock(&world.disk);
            let store = &mut disk.as_mut().unwrap().store;
            let name = "wireguard/wg1.conf".parse().unwrap();
            assert!(store.files.files.remove(&name).is_some());
            drop(disk);
            assert_eq!(saved(&world), before);
            in_folder(&world, &dir);
        } else {
            assert_eq!(code(&reply), "disk_full");
        }
        assert_eq!(
            *lock(&world.deleted),
            Vec::<String>::new(),
            "crash: {crash}"
        );
        assert!(lock(&world.engine.nets).contains_key(&wg1));
        assert!(!lock(&world.guard).contains("\"wg1\""), "crash: {crash}");
    }
}

#[test]
fn a_password_typed_again_leaves_no_second_session_behind() {
    let (_, mut keeper) = plain();
    let old = session(&mut keeper);
    let watch = keeper.answer(web(50, &old, json!({"watch": "live"}), OUTSIDE, 1));
    assert!(matches!(watch.reply, Answer::Doc(_)));
    let login = json!({"login": {"name": "rosa", "password": "contract-password"}});
    let reply = ask(&mut keeper, &old, login);
    let new = json!({"session": reply["session"]["session"]});
    let read = json!({"read": "state"});
    assert_eq!(code(&ask(&mut keeper, &old, read.clone())), "login_needed");
    // The open stream goes over to the new one, ends with it, and closing one needs no login.
    let closed = keeper.answer(web(51, &new, json!({"watch": "live"}), OUTSIDE, 1));
    assert!(matches!(closed.reply, Answer::Doc(_)));
    assert_eq!(
        ask(&mut keeper, &old, json!({"unwatch": {"id": 51}})),
        "done"
    );
    ask(
        &mut keeper,
        &new,
        change(json!({"pause": {"device": "k7m2q9x4"}})),
    );
    let pushed = keeper.next_line();
    assert!(
        pushed.id == 50 && matches!(pushed.reply, Answer::Doc(_)),
        "{pushed:?}"
    );
    assert_eq!(ask(&mut keeper, &new, json!("logout")), "done");
    keeper.tick();
    let pushed = serde_json::to_value(keeper.next_line().reply).unwrap();
    assert_eq!(code(&pushed), "login_needed");
}

#[test]
fn nobody_keeps_his_login_by_keeping_a_change_waiting() {
    for how in ["remove_token", "set_password", "remove_admin", "admin_link"] {
        let (world, mut keeper) = plain();
        let rosa = session(&mut keeper);
        let reply = ask(
            &mut keeper,
            &rosa,
            change(json!({"add_admin": {"name": "eve"}})),
        );
        assert!(reply.get("written").is_some(), "{reply}");
        let port = json!({"edit_network": {"name": "wg0", "etag": "*", "edit": {"port": 51999}}});
        let reply = ask_from(&mut keeper, &token(), change(port), "10.86.12.3", 1);
        assert!(reply["written"]["confirm"]["id"].is_u64(), "{reply}");
        let reply = match how {
            "remove_token" => ask(&mut keeper, &rosa, change(json!({"remove_token": "test"}))),
            "remove_admin" => ask(&mut keeper, &rosa, change(json!({"remove_admin": "eve"}))),
            "set_password" => {
                let words = json!({"current": "contract-password", "new": "another-password"});
                ask(&mut keeper, &rosa, json!({"set_password": words}))
            }
            _ => {
                let link = json!({"id": 1, "do": {"admin_link": "rosa"}});
                let reply = keeper.answer_shell(serde_json::from_value(link).unwrap());
                serde_json::to_value(reply.reply).unwrap()
            }
        };
        assert!(
            reply == "done" || reply.get("written").is_some(),
            "{how}: {reply}"
        );
        // The change that waited is undone, as if nobody had kept it.
        let kernel = lock(&world.engine.nets)[&"wg0".parse().unwrap()].port;
        assert_eq!(kernel, 51820, "{how}");
        let live = ask(&mut keeper, &rosa, json!({"read": "live"}));
        assert_eq!(live["doc"]["live"]["confirm"], Value::Null, "{how}");
    }
}

/// A change of the port by somebody who comes through that network, so that it can cut them off.
fn port(keeper: &mut Keeper, port: u16, waits: bool) -> Value {
    let edit = json!({"name": "wg0", "etag": "*", "edit": {"port": port}});
    let mut what = change(json!({ "edit_network": edit }));
    if !waits {
        what["change"]["confirm_now"] = json!(true);
    }
    let reply = ask_from(keeper, &token(), what, "10.86.12.2", 1);
    assert_eq!(reply["written"]["confirm"].is_object(), waits, "{reply}");
    reply["written"].clone()
}

fn called(world: &World) -> Vec<String> {
    std::mem::take(&mut lock(&world.called))
}

const BOTH: [&str; 2] = ["10.86.12.2", "10.86.12.3"];

// A device that heard the new port sends there until the old one says something.
#[test]
fn devices_are_called_back_after_a_port_that_was_taken_back() {
    let (world, mut keeper) = plain();
    port(&mut keeper, 51999, true);
    assert!(called(&world).is_empty(), "nothing before it is taken back");
    later(&world, &mut keeper, 61);
    assert_eq!(called(&world), BOTH);
    // By the person: kept, and then set back.
    port(&mut keeper, 51999, false);
    assert!(called(&world).is_empty(), "a new port is not undone");
    port(&mut keeper, 51820, false);
    assert_eq!(called(&world), BOTH);
    // What leaves the port alone calls nobody.
    ask(&mut keeper, &token(), pause());
    assert!(called(&world).is_empty());
    // Without its interface the packets would leave by the card.
    let stop = json!({"change": {"change": {"stop": "wg0"}, "confirm_now": true}});
    ask(&mut keeper, &token(), stop);
    port(&mut keeper, 51999, false);
    port(&mut keeper, 51820, false);
    assert!(called(&world).is_empty(), "of a network that is stopped");
}

// A reader that reads again only for a new revision must not keep what was undone.
#[test]
fn the_revision_changes_when_a_change_waits_and_when_it_is_undone() {
    let (world, mut keeper) = plain();
    let state = |keeper: &mut Keeper| {
        let reply = ask(keeper, &token(), json!({"read": "state"}));
        reply["doc"]["state"]["revision"].clone()
    };
    let before = state(&mut keeper);
    let written = port(&mut keeper, 51999, true);
    let waiting = state(&mut keeper);
    assert_ne!(waiting, before);
    assert_eq!(written["revision"], waiting);
    assert_eq!(live(&mut keeper)["revision"], waiting);
    later(&world, &mut keeper, 61);
    assert_eq!(state(&mut keeper), before);
    assert_eq!(live(&mut keeper)["revision"], before);
    // Kept, it stays the one that the change had while it waited.
    let written = port(&mut keeper, 51999, true);
    let confirm = json!({"confirm": {"id": written["confirm"]["id"]}});
    let reply = ask_from(&mut keeper, &token(), confirm, "10.86.12.2", 2);
    assert_eq!(reply["written"]["revision"], written["revision"], "{reply}");
}

/// A phone's own file: a way out of this machine, not a network of this server.
#[test]
fn a_file_of_a_client_is_left_alone() {
    let world = world(&files(false));
    let (root, mut keeper) = on_files(&world);
    let path = root.join("etc/wireguard/wg2.conf");
    let phone = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = {}\n\
         AllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.7:51820\n",
        wgrest_core::tunnel::base64_key(&[78; 32]),
        public(79),
    );
    std::fs::write(&path, &phone).unwrap();
    // The same with a port of its own: this server is still the one that calls.
    let site = phone.replace("Address =", "ListenPort = 51821\nAddress =");
    std::fs::write(path.with_file_name("phone1.conf"), site).unwrap();
    later(&world, &mut keeper, 6);
    let found = ask(&mut keeper, &token(), json!({"read": "files"}));
    assert_eq!(found["doc"]["files"], json!([]), "{found}");
    assert_eq!(live(&mut keeper)["faults"], json!([]));
    let adopt = json!({"adopt": {"file": "wg2", "seen_commands": []}});
    assert_eq!(code(&ask(&mut keeper, &token(), adopt)), "not_found");
    // Its name is taken: the next network gets another one.
    for _ in 0..2 {
        let add = change(json!({"add_network": {}}));
        let reply = ask(&mut keeper, &token(), add);
        let name = &reply["written"]["network"]["name"];
        assert!(name.is_string() && name != "wg2", "{reply}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), phone);
}

#[test]
fn a_server_file_without_its_port_is_told_what_it_lacks() {
    let world = world(&files(false));
    let (root, mut keeper) = on_files(&world);
    let server = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.3.0.1/24\n",
        wgrest_core::tunnel::base64_key(&[80; 32]),
    );
    std::fs::write(root.join("etc/wireguard/wg3.conf"), server).unwrap();
    later(&world, &mut keeper, 6);
    let found = ask(&mut keeper, &token(), json!({"read": "files"}));
    let broken = &found["doc"]["files"][0]["broken"];
    assert_eq!(broken["code"], "port_missing", "{found}");
    let adopt = json!({"adopt": {"file": "wg3", "seen_commands": []}});
    assert_eq!(code(&ask(&mut keeper, &token(), adopt)), "port_missing");
}

#[test]
fn an_adopted_file_with_a_fault_is_found_when_the_copy_is_lost_and_taken_once_it_is_right() {
    let world = world(&files(false));
    let (root, keeper) = on_files(&world);
    drop(keeper);
    let path = root.join("etc/wireguard/wg0.conf");
    let right = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, right.replace("ListenPort = ", "ListenPort = x")).unwrap();
    std::fs::remove_file(root.join("var/lib/wgrest/accepted.json")).unwrap();
    let mut parts = parts(&world, &root.join("keeper"), 60);
    parts.store = Box::new(FileStore::at(&root));
    let mut keeper = Keeper::start(parts).unwrap();
    later(&world, &mut keeper, 6);
    let found = ask(&mut keeper, &token(), json!({"read": "files"}));
    let broken = &found["doc"]["files"][0]["broken"];
    assert_eq!(broken["code"], "file_invalid", "{found}");
    std::fs::write(&path, right).unwrap();
    later(&world, &mut keeper, 6);
    let adopt = json!({"adopt": {"file": "wg0", "seen_commands": []}});
    let reply = ask(&mut keeper, &token(), adopt);
    assert_eq!(reply["written"]["network"]["name"], "wg0", "{reply}");
}

#[test]
fn a_new_network_keeps_off_the_port_of_a_file_that_waits() {
    let world = world(&files(false));
    let (root, mut keeper) = on_files(&world);
    let add = || change(json!({"add_network": {}}));
    let next = ask(&mut keeper, &token(), add())["written"]["network"]["port"].clone();
    let taken = next.as_u64().unwrap() + 1;
    let server = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.3.0.1/24\nListenPort = {taken}\n",
        wgrest_core::tunnel::base64_key(&[80; 32]),
    );
    std::fs::write(root.join("etc/wireguard/wg7.conf"), server).unwrap();
    later(&world, &mut keeper, 6);
    let reply = ask(&mut keeper, &token(), add());
    assert_eq!(reply["written"]["network"]["port"], taken + 1, "{reply}");
}

/// A router's own package of ForestVPN owns the routing, whether it is installed or not.
#[test]
fn a_router_asks_nothing_of_forestvpns_account() {
    let world = world(&files(false));
    lock(&world.forestvpn).engine = true;
    *lock(&world.router) = true;
    let mut keeper = keeper(&world);
    let pair = json!({"forestvpn": "pair"});
    assert_eq!(
        code(&ask(&mut keeper, &token(), pair)),
        "package_owns_routing"
    );
}

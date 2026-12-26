//! What somebody who owns the web process, or who wrote the file that an admin restores, does not
//! get.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde_json::{json, Value};
use wgrest_core::model::Secret;
use wgrest_core::tunnel::base64_key;
use wgrest_core::wire::Message;
use wgrest_doubles::lock;
use wgrest_host::keeper::Keeper;

use support::{
    ask, bundle, change, code, files, folder, keeper, later, login, parts, public, saved, session,
    token, until, web, world, World, OUTSIDE,
};

fn plain() -> (Arc<World>, Keeper) {
    let world = world(&files(false));
    let keeper = keeper(&world);
    (world, keeper)
}

/// The answer to the message of this id, whatever else is said before it.
fn answer(keeper: &mut Keeper, id: u64) -> Value {
    loop {
        let reply = keeper.next_line();
        if reply.id == id {
            return serde_json::to_value(&reply.reply).unwrap();
        }
    }
}

fn shell(keeper: &mut Keeper, act: Value) -> Value {
    let message: Message = serde_json::from_value(json!({"id": 3, "do": act})).unwrap();
    serde_json::to_value(keeper.answer_shell(message).reply).unwrap()
}

fn sealed(files: &[(&str, String)]) -> Value {
    let phrase = Secret::new("a long passphrase".to_owned());
    let file = bundle(files).seal(&phrase, [7; 28]).unwrap();
    json!({"restore": {"passphrase": "a long passphrase", "file": file}})
}

/// A provider's file whose servers have these names.
fn provider(names: &[String]) -> String {
    let mut text = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.64.0.2/32\n",
        base64_key(&[9; 32])
    );
    for (n, name) in names.iter().enumerate() {
        let range = if n == 0 { "0.0.0.0/0" } else { "10.99.0.0/16" };
        text += &format!(
            "[Peer]\nPublicKey = {}\nAllowedIPs = {range}\nEndpoint = {name}:51820\n",
            public(10)
        );
    }
    text
}

fn add_exit(name: &str, file: &str) -> Value {
    change(json!({"add_exit": {"file": {"name": name, "file": file,
        "when_down": "block", "devices": []}}}))
}

// A thread that the system does not start ends the whole program, and the state that asks for so
// many is on the disk: it would end each time it starts.
#[test]
fn a_state_that_needs_much_done_at_once_starts_a_few_threads() {
    let mut all = files(false);
    let mut exits = Vec::new();
    for n in 0..40_u8 {
        let number = 7101 + u16::from(n);
        all[0].1 += &format!(
            "\n[Peer]\n# Name = device {n}\n# Exit = {number}\nPublicKey = {}\nAllowedIPs = 10.86.12.{}/32\n",
            public(100 + n),
            100 + n
        );
        let names: Vec<String> = (0..2).map(|i| format!("s{i}.p{n}.example.net")).collect();
        let head = format!("[Interface]\n# Name = p{n}\n");
        let file = provider(&names).replacen("[Interface]\n", &head, 1);
        exits.push((format!("exits/{number}.conf"), file));
    }
    all.extend(
        exits
            .iter()
            .map(|(name, text)| (name.as_str(), text.clone())),
    );
    let world = world(&all);
    let gate = world.check_gate.clone();
    let shut = lock(&gate);
    let mut keeper = Keeper::start(parts(&world, &folder(), 60)).unwrap();
    assert_eq!(keeper.state().exits.len(), 40);
    keeper.apply_all();
    keeper.tick();
    std::thread::sleep(std::time::Duration::from_millis(300));
    drop(shut);
    // Nothing is forgotten: every name is looked up and every exit is asked.
    until(&mut keeper, |_| {
        let mut names = lock(&world.lookups).clone();
        names.sort();
        names.dedup();
        names.len() == 80
    });
    until(&mut keeper, |_| lock(&world.probes).len() >= 40);
    until(&mut keeper, |_| world.busy.0.load(Ordering::SeqCst) == 0);
    let most = world.busy.1.load(Ordering::SeqCst);
    assert!(most <= 64, "{most} at once");
}

// The keeper starts before the network does, so the first question often gets no answer.
#[test]
fn a_name_that_was_not_found_is_looked_up_again_soon() {
    let (world, mut keeper) = plain();
    *lock(&world.no_names) = true;
    let file = provider(&["one.example.net".to_owned()]);
    let reply = ask(&mut keeper, &token(), add_exit("provider", &file));
    assert!(reply.get("written").is_some(), "{reply}");
    until(&mut keeper, |_| world.busy.1.load(Ordering::SeqCst) > 0);
    keeper.apply_all();
    assert_eq!(lock(&world.lookups).len(), 1, "not at every run");
    *lock(&world.no_names) = false;
    later(&world, &mut keeper, 31);
    until(&mut keeper, |k| {
        k.apply_all();
        let nets = lock(&world.engine.nets);
        let peers = &nets[&"wgx7101".parse().unwrap()].peers;
        peers.iter().all(|p| p.peer.endpoint.is_some())
    });
}

// Whoever has the old password asks for another one while the admin uses a setup link.
#[test]
fn a_new_password_from_a_login_that_has_ended_is_not_taken() {
    let (_, mut keeper) = plain();
    let thief = session(&mut keeper);
    let link = shell(&mut keeper, json!({"admin_link": null}))["written"]["admin"]["link"].clone();
    let welcome =
        json!({"welcome": {"code": link, "name": "rosa", "password": "the-admins-own-password"}});
    keeper.hear(web(20, &Value::Null, welcome, OUTSIDE, 1));
    let steal =
        json!({"set_password": {"current": "contract-password", "new": "the-thiefs-password"}});
    keeper.hear(web(21, &thief, steal, OUTSIDE, 2));
    let (mut own, mut stolen) = (Value::Null, Value::Null);
    while own.is_null() || stolen.is_null() {
        let reply = keeper.next_line();
        let said = serde_json::to_value(&reply.reply).unwrap();
        match reply.id {
            20 => own = said,
            21 => stolen = said,
            _ => {}
        }
    }
    assert!(own.get("session").is_some(), "{own}");
    // Done before the link was used it may still be taken; it does not last. Looked at while the
    // link is used, his password is right no more.
    assert!(
        stolen == "done" || ["login_needed", "login_wrong"].contains(&code(&stolen)),
        "{stolen}"
    );
    let reply = login(&mut keeper, "the-admins-own-password");
    assert!(reply.get("session").is_some(), "{reply}");
}

// Or he does so once a second, so that no link would live until the admin has opened it.
#[test]
fn a_setup_link_outlives_a_new_password() {
    let (_, mut keeper) = plain();
    let thief = session(&mut keeper);
    let link = shell(&mut keeper, json!({"admin_link": null}))["written"]["admin"]["link"].clone();
    let steal =
        json!({"set_password": {"current": "contract-password", "new": "the-thiefs-password"}});
    assert_eq!(ask(&mut keeper, &thief, steal), "done");
    let welcome =
        json!({"welcome": {"code": link, "name": "rosa", "password": "the-admins-own-password"}});
    let own = ask(&mut keeper, &Value::Null, welcome);
    assert!(own.get("session").is_some(), "{own}");
    let state = ask(&mut keeper, &thief, json!({"read": "state"}));
    assert_eq!(code(&state), "login_needed");
}

#[test]
fn a_backup_and_a_restore_end_with_the_login_that_asked() {
    let mut all = files(false);
    let second = all[1].1.replace("# Name = rosa", "# Name = eve");
    let second = second.split("[Admin]").nth(1).unwrap().to_owned();
    all[1].1 += &format!("\n[Admin]{second}");
    let world = world(&all);
    let mut keeper = keeper(&world);
    let login = json!({"login": {"name": "eve", "password": "contract-password"}});
    let reply = ask(&mut keeper, &Value::Null, login);
    let eve = json!({"session": reply["session"]["session"]});
    assert!(eve["session"].is_string(), "{reply}");
    let mut other = files(false);
    other[0].1 = other[0].1.replace("51820", "51999");
    let backup = json!({"backup": {"passphrase": "a long passphrase"}});
    keeper.hear(web(20, &eve, sealed(&other), OUTSIDE, 1));
    keeper.hear(web(21, &eve, backup, OUTSIDE, 1));
    let reply = shell(&mut keeper, change(json!({"remove_admin": "eve"})));
    assert!(reply.get("written").is_some(), "{reply}");
    let (mut restore, mut backup) = (Value::Null, Value::Null);
    while restore.is_null() || backup.is_null() {
        let reply = keeper.next_line();
        let said = serde_json::to_value(&reply.reply).unwrap();
        match reply.id {
            20 => restore = said,
            21 => backup = said,
            _ => {}
        }
    }
    assert_eq!(code(&restore), "login_needed");
    assert_eq!(code(&backup), "login_needed");
    let port = lock(&world.engine.nets)[&"wg0".parse().unwrap()].port;
    assert_eq!(port, 51820);
}

// The first lines of both chains drop what they do not know on an interface of ours: with the
// name of the card in a backup nobody would reach the server any more.
#[test]
fn a_network_never_takes_the_name_of_something_else() {
    for name in ["eth0", "wgx7101", "fvpn0", "home+"] {
        let (world, mut keeper) = plain();
        *lock(&world.uplink) = Some("192.0.2.10/24");
        keeper.apply_all();
        let auth = session(&mut keeper);
        let mut all = files(false);
        let file = format!("wireguard/{name}.conf");
        let more = format!(
            "[Interface]\n# Adopted = none\nPrivateKey = {}\nAddress = 10.7.0.1/24\nListenPort = 51900\n",
            base64_key(&[7; 32])
        );
        all.push((&file, more));
        keeper.hear(web(20, &auth, sealed(&all), OUTSIDE, 1));
        let reply = answer(&mut keeper, 20);
        assert_eq!(code(&reply), "name_in_use", "{name}");
        let shut = format!("iifname {{ \"wg0\", \"{name}\"");
        let other = format!("iifname {{ \"{name}\"");
        let tried = |text: &String| text.contains(&shut) || text.contains(&other);
        assert!(!lock(&world.guards).iter().any(tried), "{name}: tried");
        assert!(!saved(&world).contains("51900"));
    }
}

#[test]
fn what_web_says_of_itself_is_short() {
    let (_, mut keeper) = plain();
    let report = |version: String| json!({"web_report": {"newer_version": version}});
    let reply = ask(&mut keeper, &Value::Null, report("3.0.1".to_owned()));
    assert_eq!(reply, "done");
    let reply = ask(&mut keeper, &Value::Null, report("x".repeat(100_000)));
    assert_eq!(code(&reply), "too_large");
    let state = ask(&mut keeper, &token(), json!({"read": "state"}));
    assert_eq!(state["doc"]["state"]["server"]["newer_version"], "3.0.1");
}

// Each document but this one costs a look at the machine or a file, at every turn of the thread.
#[test]
fn only_the_live_document_is_watched() {
    let (_, mut keeper) = plain();
    for what in [
        json!("state"),
        json!("engine"),
        json!({"network_file": "wg0"}),
    ] {
        let reply = ask(&mut keeper, &token(), json!({ "watch": what }));
        assert_eq!(code(&reply), "bad_request", "{what}");
    }
    let reply = ask(&mut keeper, &token(), json!({"watch": "live"}));
    assert!(reply["doc"]["live"].is_object(), "{reply}");
}

// Every save and every start reads and copies all of it.
#[test]
fn the_files_together_stay_of_a_size_that_can_be_read_again() {
    let (world, mut keeper) = plain();
    let file = provider(&["192.0.2.7".to_owned()]);
    let file = format!("{file}# {}\n", "x".repeat(255_000));
    let mut last = Value::Null;
    for n in 0..80 {
        last = ask(&mut keeper, &token(), add_exit(&format!("p{n}"), &file));
        if last.get("error").is_some() {
            break;
        }
    }
    assert_eq!(code(&last), "too_large");
    assert!(saved(&world).len() > 4 << 20, "that is too early");
    // What makes it smaller is still taken.
    let remove = change(json!({"remove_exit": "7101"}));
    let reply = ask(&mut keeper, &token(), remove);
    assert!(reply.get("written").is_some(), "{reply}");
}

#[test]
fn a_key_that_stands_in_a_comment_without_its_name_is_hidden() {
    let old = base64_key(&[44; 32]);
    let mut files = files(false);
    files[0].1 += &format!("# PrivateKey {old}\n# the phone's: {old}, do not lose\n");
    let mut keeper = keeper(&world(&files));
    let read = json!({"read": {"network_file": "wg0"}});
    let reply = ask(&mut keeper, &token(), read);
    let text = reply["doc"]["network_file"].as_str().unwrap();
    assert!(!text.contains(&old), "{text}");
    assert!(
        text.contains("# the phone's: (hidden), do not lose\n"),
        "{text}"
    );
    // A public key is what the page compares with a device's own.
    assert!(
        text.contains(&format!("PublicKey = {}\n", public(61))),
        "{text}"
    );
}

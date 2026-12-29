//! The exits and ForestVPN as the keeper runs them, over parts in memory.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use wgrest_core::code::Code;
use wgrest_core::wire::{EngineState, ForestVpnCtx};
use wgrest_doubles::lock;
use wgrest_host::keeper::Keeper;

use support::{
    ask, ask_from, change, code, files, keeper, later, parts, session, token, until, world, World,
};

const PROVIDER: &str = "[Interface]\nPrivateKey = KCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkc=\nAddress = 10.64.0.2/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = SGVsbG8gdGhpcyBpcyBub3QgYSByZWFsIGtleSAxMjM=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.7:51820\n";

fn file_exit(keeper: &mut Keeper, when_down: &str) -> Value {
    let what = json!({"add_exit": {"file": {"name": "provider", "file": PROVIDER,
        "when_down": when_down, "devices": ["p3x8c1va"]}}});
    ask(keeper, &token(), change(what))
}

/// ForestVPN is there: an engine, an account on the given plan.
fn account(world: &World, linked: bool, free: bool) {
    *lock(&world.forestvpn) = ForestVpnCtx {
        apps_possible: true,
        openwrt: false,
        engine: true,
        linked,
        free,
    };
}

fn plain() -> (Arc<World>, Keeper) {
    let world = world(&files(false));
    let keeper = keeper(&world);
    (world, keeper)
}

fn live(keeper: &mut Keeper) -> Value {
    ask(keeper, &token(), json!({"read": "live"}))["doc"]["live"].clone()
}

fn kernel_peers(world: &World, net: &str) -> usize {
    let nets = lock(&world.engine.nets);
    nets.get(&net.parse().unwrap()).map_or(0, |s| s.peers.len())
}

#[test]
fn a_file_exit_gets_its_peers() {
    let (world, mut keeper) = plain();
    let reply = file_exit(&mut keeper, "block");
    assert!(
        reply["written"]["faults"].as_array().unwrap().is_empty(),
        "{reply}"
    );
    assert_eq!(kernel_peers(&world, "wgx7101"), 1);
}

#[test]
fn a_silent_exit_is_said_after_three_misses_and_direct_takes_over() {
    for (when_down, leaves_direct) in [("block", false), ("direct", true)] {
        let (world, mut keeper) = plain();
        file_exit(&mut keeper, when_down);
        *lock(&world.answers) = Some(false);
        for _ in 0..3 {
            let asked = lock(&world.probes).len();
            later(&world, &mut keeper, 16);
            until(&mut keeper, |_| lock(&world.probes).len() > asked);
        }
        until(&mut keeper, |k| {
            live(k)["exits"]["7101"]["state"] == "no_answer"
        });
        assert_eq!(lock(&world.probes)[0], "wgx7101 10.64.0.1");
        let direct = |world: &World| !lock(&world.led).contains(&"10.86.12.3/32".to_owned());
        until(&mut keeper, |_| direct(&world) == leaves_direct);
        // One answer opens it; the devices move back after a minute of answers.
        *lock(&world.answers) = Some(true);
        for _ in 0..6 {
            let asked = lock(&world.probes).len();
            later(&world, &mut keeper, 16);
            until(&mut keeper, |_| lock(&world.probes).len() > asked);
        }
        until(&mut keeper, |k| live(k)["exits"]["7101"]["state"] == "open");
        until(&mut keeper, |_| !direct(&world));
    }
}

#[test]
fn an_exit_nobody_uses_is_not_asked() {
    let (world, mut keeper) = plain();
    let what = json!({"add_exit": {"file": {"name": "p", "file": PROVIDER,
        "when_down": "block", "devices": []}}});
    ask(&mut keeper, &token(), change(what));
    later(&world, &mut keeper, 60);
    assert!(lock(&world.probes).is_empty());
}

fn forestvpn_exit(location: &str, spend: bool) -> Value {
    change(
        json!({"add_exit": {"forestvpn": {"location": location, "when_down": "block",
        "devices": ["p3x8c1va"], "spend_connection": spend}}}),
    )
}

#[test]
fn an_engine_that_does_not_answer_its_socket_is_said_at_once() {
    let (world, mut keeper) = plain();
    account(&world, false, true);
    ask(&mut keeper, &token(), forestvpn_exit("smart", true));
    *lock(&world.silent) = true;
    // Read once, long before the three questions of 15 s each.
    later(&world, &mut keeper, 11);
    until(&mut keeper, |k| {
        live(k)["exits"]["forestvpn"]["state"] == "no_answer"
    });
}

#[test]
fn a_silent_socket_moves_no_device_off_an_exit_that_answers() {
    let (world, mut keeper) = plain();
    account(&world, false, true);
    let mut exit = forestvpn_exit("smart", true);
    exit["change"]["change"]["add_exit"]["forestvpn"]["when_down"] = json!("direct");
    ask(&mut keeper, &token(), exit);
    until(&mut keeper, |k| {
        live(k)["exits"]["forestvpn"]["state"] == "open"
    });
    *lock(&world.silent) = true;
    later(&world, &mut keeper, 11);
    until(&mut keeper, |k| {
        live(k)["exits"]["forestvpn"]["state"] == "no_answer"
    });
    // The next question goes through the exit and is answered: it works.
    let asked = lock(&world.probes).len();
    later(&world, &mut keeper, 6);
    until(&mut keeper, |_| lock(&world.probes).len() > asked);
    until(&mut keeper, |k| {
        live(k)["exits"]["forestvpn"]["state"] == "open"
    });
    assert!(lock(&world.led).contains(&"10.86.12.3/32".to_owned()));
}

fn units(world: &World) -> Vec<String> {
    lock(&world.units).clone()
}

fn running(world: &World) -> bool {
    lock(&world.supervisor.running).contains("wgrest-exit.service")
}

#[test]
fn the_forestvpn_exit_runs_its_unit_and_the_place_is_set_with_the_admins_word() {
    let (world, mut keeper) = plain();
    account(&world, true, true);
    assert_eq!(
        code(&ask(&mut keeper, &token(), forestvpn_exit("de-fra", false))),
        "free_connection_cost"
    );
    assert!(!running(&world));
    ask(&mut keeper, &token(), forestvpn_exit("de-fra", true));
    assert!(running(&world));
    until(&mut keeper, |_| {
        lock(&world.account_calls).contains(&"set_location de-fra true".to_owned())
    });
    // A place that differs after that is not moved back on Free.
    *lock(&world.place) = Some("nl-ams".parse().unwrap());
    let calls = lock(&world.account_calls).len();
    for _ in 0..3 {
        later(&world, &mut keeper, 70);
        until(&mut keeper, |_| lock(&world.account_calls).len() > calls);
    }
    let sets = lock(&world.account_calls)
        .iter()
        .filter(|c| c.starts_with("set_location"))
        .count();
    assert_eq!(sets, 1);
}

#[test]
fn on_premium_the_file_is_the_source_of_the_place() {
    let (world, mut keeper) = plain();
    account(&world, true, false);
    ask(&mut keeper, &token(), forestvpn_exit("de-fra", false));
    until(&mut keeper, |_| {
        lock(&world.account_calls)
            .iter()
            .any(|c| c == "set_location de-fra true")
    });
}

#[test]
fn free_used_up_is_said_with_its_time() {
    let (world, mut keeper) = plain();
    account(&world, true, true);
    ask(&mut keeper, &token(), forestvpn_exit("smart", true));
    *lock(&world.engine_state) = Some((EngineState::StoppedRefused, Some("cp.quota_exceeded")));
    later(&world, &mut keeper, 11);
    until(&mut keeper, |k| {
        live(k)["exits"]["forestvpn"]["state"] == "used_up"
    });
    assert_eq!(
        live(&mut keeper)["exits"]["forestvpn"]["until"],
        4_000_000_000_u64
    );
}

fn apps(on: bool) -> Value {
    change(json!({"forestvpn_apps": {"on": on, "spend_connection": true}}))
}

#[test]
fn the_app_switch_runs_the_unit_and_takes_the_exit_back_before_it_goes() {
    let (world, mut keeper) = plain();
    account(&world, true, false);
    ask(&mut keeper, &token(), apps(true));
    until(&mut keeper, |_| {
        lock(&world.account_calls).contains(&"apps_tick true".to_owned())
    });
    assert!(units(&world).contains(&"ensure wgrest-exit.service --mesh".to_owned()));
    until(&mut keeper, |k| live(k)["apps"]["state"] == "on");
    ask(&mut keeper, &token(), apps(false));
    until(&mut keeper, |_| !running(&world));
    let calls = lock(&world.order).clone();
    let off = calls.iter().position(|c| c == "apps_tick false").unwrap();
    let stop = calls
        .iter()
        .position(|c| c == "stop wgrest-exit.service")
        .unwrap();
    assert!(off < stop, "{calls:?}");
    assert_eq!(live(&mut keeper)["apps"], Value::Null);
}

// Else the page asks to link a server that is linked, and nothing there unlinks it.
#[test]
fn a_linked_account_is_shown_while_the_engine_does_not_run() {
    let (world, dir) = (world(&files(false)), support::folder());
    let mut keeper = Keeper::start(support::parts(&world, &dir, 60)).unwrap();
    account(&world, true, false);
    ask(&mut keeper, &token(), apps(true));
    until(&mut keeper, |k| live(k)["forestvpn"]["linked"] == true);
    ask(&mut keeper, &token(), apps(false));
    until(&mut keeper, |_| !running(&world));
    drop(keeper);
    let mut keeper = Keeper::start(support::parts(&world, &dir, 60)).unwrap();
    let shown = live(&mut keeper)["forestvpn"].clone();
    assert_eq!(shown["linked"], true, "{shown}");
    assert_eq!(shown["tier"], "premium", "{shown}");
    let reply = ask(&mut keeper, &token(), json!({"forestvpn": "unlink"}));
    assert!(reply["written"].is_object(), "{reply}");
    assert_ne!(live(&mut keeper)["forestvpn"]["linked"], true);
}

#[test]
fn a_code_is_open_the_unit_runs_and_ten_minutes_more() {
    let (world, mut keeper) = plain();
    account(&world, false, true);
    let reply = ask(&mut keeper, &token(), json!({"forestvpn": "pair"}));
    assert_eq!(reply["pairing"]["code"], "ABCD-1234", "{reply}");
    assert!(running(&world));
    assert_eq!(live(&mut keeper)["pair"]["code"], "ABCD-1234");
    ask(&mut keeper, &token(), json!({"forestvpn": "pair_end"}));
    assert_eq!(live(&mut keeper)["pair"], Value::Null);
    later(&world, &mut keeper, 500);
    until(&mut keeper, |_| running(&world));
    later(&world, &mut keeper, 200);
    until(&mut keeper, |_| !running(&world));
}

#[test]
fn an_account_number_is_taken_only_over_https_and_unlink_ends_everything() {
    let (world, mut keeper) = plain();
    account(&world, false, true);
    let link = json!({"forestvpn": {"link": "00000000000000000000000000000000"}});
    let session = session(&mut keeper);
    let via = json!({"ip": "203.0.113.9", "https": false, "connection": 1});
    let mut message = json!({"id": 7, "via": via, "do": link.clone()});
    message["auth"] = session.clone();
    let reply = keeper.answer(serde_json::from_value(message).unwrap());
    let reply = serde_json::to_value(&reply.reply).unwrap();
    assert_eq!(code(&reply), "pairing_https");
    assert!(lock(&world.account_calls).is_empty());
    let reply = ask_from(&mut keeper, &session, link, "203.0.113.9", 2);
    assert!(reply["written"].is_object(), "{reply}");
    ask(&mut keeper, &token(), apps(true));
    ask(&mut keeper, &token(), forestvpn_exit("smart", true));
    let reply = ask(&mut keeper, &token(), json!({"forestvpn": "unlink"}));
    assert!(reply["written"].is_object(), "{reply}");
    assert!(!support::saved(&world).contains("ForestVPNApps = on"));
    let state = ask(&mut keeper, &token(), json!({"read": "state"}));
    assert_eq!(state["doc"]["state"]["exits"], json!([]));
    // What is known of the account outlives the unit: the switch now needs a link.
    assert_eq!(code(&ask(&mut keeper, &token(), apps(true))), "link_needed");
}

#[test]
fn the_places_come_from_the_engine() {
    let (world, mut keeper) = plain();
    let read = json!({"read": "locations"});
    assert_eq!(
        code(&ask(&mut keeper, &token(), read.clone())),
        "engine_missing"
    );
    account(&world, true, true);
    let reply = ask(&mut keeper, &token(), read);
    assert_eq!(reply["doc"]["locations"][0]["id"], "de-fra", "{reply}");
}

#[test]
fn a_new_key_is_not_written_over_a_foreign_exit_interface() {
    let (world, mut keeper) = plain();
    lock(&world.engine.nets).insert(
        "wgx7101".parse().unwrap(),
        wgrest_core::tunnel::Seen {
            key: wgrest_core::tunnel::SecretKey::new([99; 32])
                .public()
                .unwrap(),
            port: 7,
            policy: None,
            peers: Vec::new(),
        },
    );
    assert_eq!(code(&file_exit(&mut keeper, "block")), "name_in_use");
    assert_eq!(kernel_peers(&world, "wgx7101"), 0);
}

#[test]
fn without_a_way_out_of_its_own_an_exit_is_not_blamed() {
    let (world, mut keeper) = plain();
    *lock(&world.offline) = true;
    assert_eq!(keeper.apply_all(), []);
    *lock(&world.answers) = Some(false);
    file_exit(&mut keeper, "direct");
    for _ in 0..4 {
        let asked = lock(&world.probes).len();
        later(&world, &mut keeper, 16);
        until(&mut keeper, |_| lock(&world.probes).len() > asked);
    }
    assert_eq!(live(&mut keeper)["exits"]["7101"]["state"], "connecting");
    assert!(lock(&world.led).contains(&"10.86.12.3/32".to_owned()));
}

// A name is looked up when it is new, and again only after a silence.
#[test]
fn a_providers_name_is_looked_up_again_only_when_its_server_is_silent() {
    let (world, mut keeper) = plain();
    let named = PROVIDER.replace("192.0.2.7:", "vpn.example.net:");
    let what = json!({"add_exit": {"file": {"name": "p", "file": named,
        "when_down": "block", "devices": ["p3x8c1va"]}}});
    ask(&mut keeper, &token(), change(what));
    until(&mut keeper, |_| {
        let nets = lock(&world.engine.nets);
        let mut peers = nets.values().flat_map(|net| &net.peers);
        peers.any(|p| p.peer.endpoint.is_some())
    });
    let lookups = || lock(&world.lookups).len();
    assert_eq!(lookups(), 1);
    let heard = |ago: u64| {
        let net = "wgx7101".parse().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let at = now + world.later.load(Ordering::Relaxed) - ago;
        lock(&world.engine.nets).get_mut(&net).unwrap().peers[0].handshake = Some(at);
    };
    for _ in 0..3 {
        world.later.fetch_add(200, Ordering::Relaxed);
        heard(100);
        keeper.tick();
    }
    assert_eq!(lookups(), 1, "looked up while the exit works");
    world.later.fetch_add(200, Ordering::Relaxed);
    heard(181);
    keeper.tick();
    assert_eq!(lookups(), 2);
    // Not again at once.
    later(&world, &mut keeper, 31);
    assert_eq!(lookups(), 2);
}

#[test]
fn what_a_providers_file_had_that_never_runs_is_said_when_it_is_added() {
    let (_, mut keeper) = plain();
    let with = PROVIDER.replace("[Peer]", "PostUp = echo x\n[Peer]");
    let what = json!({"add_exit": {"file": {"name": "provider", "file": with,
        "when_down": "block", "devices": []}}});
    let reply = ask(&mut keeper, &token(), change(what));
    let notes = &reply["written"]["exit"]["notes"];
    assert_eq!(notes[0]["code"], "exit_file_hooks", "{reply}");
}

fn asks(world: &World, place: &str) -> usize {
    let call = format!("set_location {place} true");
    lock(&world.account_calls)
        .iter()
        .filter(|c| **c == call)
        .count()
}

/// Lets the engine be read some times, each `seconds` after the last.
fn reads(world: &World, keeper: &mut Keeper, seconds: u64) {
    for _ in 0..3 {
        let calls = lock(&world.account_calls).len();
        later(world, keeper, seconds);
        until(keeper, |_| lock(&world.account_calls).len() > calls);
    }
}

fn wall(world: &World) -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs() + world.later.load(Ordering::Relaxed)
}

/// The exit stands in Amsterdam and the engine refuses to move it to Frankfurt.
fn refused(free: bool, names: Option<u64>) -> (Arc<World>, Keeper, u64) {
    refused_as(None, free, names)
}

fn refused_as(
    code: Option<&'static str>,
    free: bool,
    names: Option<u64>,
) -> (Arc<World>, Keeper, u64) {
    let (world, mut keeper) = plain();
    *lock(&world.refusal) = code;
    account(&world, true, free);
    *lock(&world.place) = Some("nl-ams".parse().unwrap());
    let again = wall(&world) + names.unwrap_or(3600);
    *lock(&world.refuses) = Some(names.map(|_| again));
    ask(&mut keeper, &token(), forestvpn_exit("de-fra", free));
    until(&mut keeper, |_| asks(&world, "de-fra") == 1);
    later(&world, &mut keeper, 11);
    until(&mut keeper, |k| {
        live(k)["forestvpn"]["refused_change"]["location"] == "de-fra"
    });
    (world, keeper, again)
}

fn shown_again(keeper: &mut Keeper) -> Value {
    live(keeper)["forestvpn"]["refused_change"]["again"].clone()
}

#[test]
fn a_refused_place_is_asked_again_only_when_the_refusal_can_be_over() {
    for free in [true, false] {
        let (world, mut keeper, again) = refused(free, Some(7200));
        assert_eq!(shown_again(&mut keeper), again, "free {free}");
        reads(&world, &mut keeper, 600);
        assert_eq!(asks(&world, "de-fra"), 1, "free {free}");
        // Past the time the engine named: one try, which it refuses again.
        reads(&world, &mut keeper, 2000);
        assert_eq!(asks(&world, "de-fra"), 2, "free {free}");
        let shown = shown_again(&mut keeper);
        if free {
            // The admin's word was good for that one try.
            assert_eq!(shown, Value::Null);
            // Neither time nor a call that only adds devices asks again.
            ask(&mut keeper, &token(), forestvpn_exit("de-fra", false));
            reads(&world, &mut keeper, 4000);
            assert_eq!(asks(&world, "de-fra"), 2);
            assert_eq!(
                live(&mut keeper)["forestvpn"]["refused_change"]["location"],
                "de-fra"
            );
        } else {
            assert!(shown.as_u64().unwrap() > wall(&world));
            // And again an hour after a try that was refused without a new time.
            reads(&world, &mut keeper, 600);
            assert_eq!(asks(&world, "de-fra"), 2);
            reads(&world, &mut keeper, 700);
            assert_eq!(asks(&world, "de-fra"), 3);
        }
    }
}

#[test]
fn a_refusal_without_a_time_waits_an_hour() {
    let (world, mut keeper, _) = refused(false, None);
    reads(&world, &mut keeper, 1000);
    assert_eq!(asks(&world, "de-fra"), 1);
    reads(&world, &mut keeper, 400);
    assert_eq!(asks(&world, "de-fra"), 2);
}

#[test]
fn another_choice_ends_the_wait_and_so_does_the_old_one_again() {
    for free in [true, false] {
        let (world, mut keeper, _) = refused(free, Some(7200));
        // The same place, chosen anew: asked at once, though the engine still tells of the refusal.
        let pick = |place: &str| {
            change(json!({"edit_exit": {"id": "forestvpn", "etag": "*",
                "edit": {"location": place, "spend_connection": free}}}))
        };
        ask(&mut keeper, &token(), pick("de-fra"));
        until(&mut keeper, |_| asks(&world, "de-fra") == 2);
        // The place the exit stands at: nothing is refused any more.
        ask(&mut keeper, &token(), pick("nl-ams"));
        until(&mut keeper, |k| {
            live(k)["forestvpn"]["refused_change"].is_null()
        });
        reads(&world, &mut keeper, 4000);
        assert_eq!(asks(&world, "de-fra"), 2, "free {free}");
    }
}

#[test]
fn the_wait_and_the_admins_word_outlive_the_keeper() {
    let (world, _, again) = refused(true, Some(7200));
    let dir = lock(&world.folder).clone().unwrap();
    let mut keeper = Keeper::start(parts(&world, &dir, 60)).unwrap();
    keeper.apply_all();
    reads(&world, &mut keeper, 600);
    assert_eq!(asks(&world, "de-fra"), 1);
    assert_eq!(shown_again(&mut keeper), again);
    // Also when the engine forgot what it refused.
    *lock(&world.refused) = None;
    reads(&world, &mut keeper, 2000);
    assert_eq!(asks(&world, "de-fra"), 2);
}

/// One reading of the engine that shows `chosen`, and `refused` as the place it refused last.
fn reads_as(world: &World, keeper: &mut Keeper, chosen: &str, refused: Option<&str>) {
    *lock(&world.place) = Some(chosen.parse().unwrap());
    *lock(&world.refused) = refused.map(|p| p.parse().unwrap());
    reads(world, keeper, 11);
}

#[test]
fn a_reading_made_while_the_engine_asks_does_not_give_the_word_back() {
    let (world, mut keeper, _) = refused(true, Some(7200));
    reads(&world, &mut keeper, 3000);
    assert_eq!(asks(&world, "de-fra"), 2);
    // The engine shows the asked place as chosen before it has its answer.
    reads_as(&world, &mut keeper, "de-fra", None);
    reads_as(&world, &mut keeper, "nl-ams", Some("de-fra"));
    reads(&world, &mut keeper, 4000);
    reads(&world, &mut keeper, 4000);
    assert_eq!(asks(&world, "de-fra"), 2);
    assert_eq!(shown_again(&mut keeper), Value::Null);
}

#[test]
fn a_word_that_the_admin_never_gave_is_not_made_up() {
    // Refused on Premium, where no word is asked for; then the plan ends.
    let (world, mut keeper, _) = refused(false, Some(7200));
    account(&world, true, true);
    reads(&world, &mut keeper, 3000);
    assert_eq!(asks(&world, "de-fra"), 1);
    assert_eq!(shown_again(&mut keeper), Value::Null);
}

#[test]
fn the_old_place_and_back_without_the_word_asks_nothing() {
    // On Free: back to the old place, then the refused one again without the word.
    let (world, mut keeper, _) = refused(true, Some(7200));
    ask(&mut keeper, &token(), forestvpn_exit("nl-ams", true));
    reads(&world, &mut keeper, 11);
    ask(&mut keeper, &token(), forestvpn_exit("de-fra", false));
    reads(&world, &mut keeper, 4000);
    reads(&world, &mut keeper, 4000);
    assert_eq!(asks(&world, "de-fra"), 1);
}

#[test]
fn a_later_time_from_the_engine_moves_the_wait_also_when_the_old_one_has_passed() {
    let (world, mut keeper, _) = refused(true, Some(7200));
    reads(&world, &mut keeper, 2000);
    // No reading with the old time is under way once this one is shown.
    account(&world, false, true);
    later(&world, &mut keeper, 11);
    until(&mut keeper, |k| {
        k.tick();
        live(k)["forestvpn"]["linked"] == false
    });
    account(&world, true, true);
    // The engine's own try was refused again; the first reading after the old time says so.
    let next = wall(&world) + 90_000;
    *lock(&world.refuses) = Some(Some(next));
    later(&world, &mut keeper, 1500);
    reads(&world, &mut keeper, 11);
    assert_eq!(asks(&world, "de-fra"), 1);
    assert_eq!(shown_again(&mut keeper), next);
}

// The engine opens its socket before it has its list of places, and knows none until then.
#[test]
fn a_later_try_that_the_engine_does_not_take_is_made_again_in_a_minute() {
    for free in [true, false] {
        for not_taken in [Code::NotFound, Code::BadRequest, Code::ExitNoAnswer] {
            let (world, mut keeper, _) = refused(free, Some(7200));
            *lock(&world.not_taken) = Some(not_taken);
            // It has no list of places yet.
            *lock(&world.engine_state) = Some((EngineState::Connecting, None));
            later(&world, &mut keeper, 7300);
            until(&mut keeper, |_| asks(&world, "de-fra") == 2);
            if not_taken == Code::ExitNoAnswer {
                // It may have taken this one: the word is spent, and Premium waits an hour.
                reads(&world, &mut keeper, 70);
                assert_eq!(asks(&world, "de-fra"), 2, "free {free}");
                continue;
            }
            until(&mut keeper, |k| {
                let again = shown_again(k).as_u64();
                again.is_some_and(|at| at <= wall(&world) + 60)
            });
            *lock(&world.not_taken) = None;
            later(&world, &mut keeper, 61);
            until(&mut keeper, |_| asks(&world, "de-fra") == 3);
        }
    }
}

#[test]
fn the_kept_word_goes_with_the_exit_it_was_given_for() {
    let (world, mut keeper, _) = refused(true, Some(7200));
    let kept = lock(&world.folder).clone().unwrap().join("refused");
    assert!(!std::fs::read_to_string(&kept).unwrap().is_empty());
    // With no exit and no apps the engine is stopped and no status is read.
    ask(
        &mut keeper,
        &token(),
        change(json!({"remove_exit": "forestvpn"})),
    );
    later(&world, &mut keeper, 11);
    until(&mut keeper, |_| {
        std::fs::read_to_string(&kept).unwrap().is_empty()
    });
}

// An engine before 0.38 ends its connection when it is refused: it is not tried later.
#[test]
fn the_kept_word_does_not_go_back_to_the_old_engine() {
    let (world, mut keeper, _) = refused(true, Some(7200));
    let session = session(&mut keeper);
    assert_eq!(ask(&mut keeper, &session, json!("engine_install")), "done");
    *lock(&world.silent) = true;
    reads(&world, &mut keeper, 11);
    later(&world, &mut keeper, 61);
    until(&mut keeper, |_| {
        lock(&world.order).contains(&"engine_back".to_owned())
    });
    // The old engine names no refusal of its own.
    (*lock(&world.silent), *lock(&world.refused)) = (false, None);
    later(&world, &mut keeper, 8000);
    reads(&world, &mut keeper, 11);
    // Still said, with no next try: the admin can choose again.
    let change = live(&mut keeper)["forestvpn"]["refused_change"].clone();
    assert_eq!(change["location"], "de-fra", "{change}");
    assert_eq!(change["again"], Value::Null, "{change}");
    assert_eq!(asks(&world, "de-fra"), 1);
}

// The engine names only a guess for the data limit, which starts anew at midnight UTC.
#[test]
fn a_refusal_for_data_is_tried_again_after_midnight_utc() {
    for (free, names) in [(true, Some(30)), (true, None), (false, Some(30))] {
        let (world, mut keeper, _) = refused_as(Some("cp.data_cap_reached"), free, names);
        let again = shown_again(&mut keeper).as_u64().unwrap();
        // Five minutes after: the engine may answer from memory until then.
        assert_eq!(again % 86_400, 300, "free {free}");
        assert!(again > wall(&world) && again <= wall(&world) + 86_700);
        later(&world, &mut keeper, again - wall(&world) - 60);
        reads(&world, &mut keeper, 11);
        assert_eq!(asks(&world, "de-fra"), 1, "free {free}");
        later(&world, &mut keeper, 60);
        until(&mut keeper, |_| asks(&world, "de-fra") == 2);
    }
}

// A connected engine has its list: its "no such place" is an answer.
#[test]
fn a_place_that_is_gone_is_not_asked_for_every_minute() {
    let (world, mut keeper, _) = refused(true, Some(7200));
    *lock(&world.not_taken) = Some(Code::NotFound);
    later(&world, &mut keeper, 7300);
    until(&mut keeper, |_| asks(&world, "de-fra") == 2);
    reads(&world, &mut keeper, 70);
    assert_eq!(asks(&world, "de-fra"), 2);
    assert_eq!(shown_again(&mut keeper), Value::Null);
}

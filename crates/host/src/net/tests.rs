use std::sync::mpsc;
use std::time::Duration;

use super::facts::{drops, setting};
use super::*;
use wgrest_core::wire::FirewallFound;

mod drive;

#[test]
fn only_what_differs_is_taken_away_and_added() {
    let (stale, new) = difference(&[1, 2, 3], &[2, 3, 4]);
    assert_eq!((stale, new), (vec![&1], vec![&4]));
    let (stale, new) = difference(&[1, 2], &[1, 2]);
    assert!(stale.is_empty() && new.is_empty());
}

fn woken(events: &[(u64, Event)]) -> Vec<Wake> {
    let (send, events_in) = mpsc::channel();
    let (wake, woken) = mpsc::channel();
    let events = events.to_vec();
    let patience = Duration::from_millis(200);
    let feeder = std::thread::spawn(move || {
        for (pause, event) in events {
            std::thread::sleep(Duration::from_millis(pause));
            send.send(event).unwrap();
        }
    });
    collect(&events_in, &wake, patience);
    feeder.join().unwrap();
    drop(wake);
    woken.iter().collect()
}

#[test]
fn events_close_together_wake_once_and_a_deletion_does_not_wait() {
    use Event::{Changed, Deleted, Lost};
    assert_eq!(
        woken(&[(0, Changed), (0, Changed), (0, Changed)]),
        [Wake::Changed]
    );
    assert_eq!(
        woken(&[(0, Changed), (500, Changed)]),
        [Wake::Changed, Wake::Changed]
    );
    assert_eq!(woken(&[(0, Changed), (0, Deleted)]), [Wake::Deleted]);
    assert_eq!(
        woken(&[(0, Deleted), (0, Changed)]),
        [Wake::Deleted, Wake::Changed]
    );
    assert_eq!(
        woken(&[(0, Lost), (0, Changed)]),
        [Wake::Changed, Wake::Changed]
    );
}

// As `nft -j list chain inet wgrest arrived` prints it.
#[test]
fn the_counting_lines_are_read_in_their_order() {
    let counter = |port: u16, packets: u64| {
        format!(
            r#"{{"rule":{{"expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"udp","field":"dport"}}}},"right":{port}}}}},{{"counter":{{"packets":{packets},"bytes":1}}}}]}}}}"#
        )
    };
    let page = r#"{"rule":{"expr":[{"match":{"left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"counter":{"packets":9,"bytes":1}},{"drop":null}]}}"#;
    let turned = page.replace("443", "53").replace("drop", "reject");
    let listing = format!(
        r#"{{"nftables":[{{"chain":{{}}}},{turned},{},{},{page}]}}"#,
        counter(51820, 3),
        counter(51821, 0)
    );
    assert_eq!(counts(&listing), [3, 0]);
    assert!(counts("not json").is_empty());
}

#[test]
fn a_chain_that_drops_is_found_unless_its_program_is_handled() {
    let chain = |family: &str, table: &str, hook: &str, policy: &str| {
        format!(
            r#"{{"chain":{{"family":"{family}","table":"{table}","name":"c","hook":"{hook}","policy":"{policy}"}}}}"#
        )
    };
    let listing = format!(
        r#"{{"nftables":[{},{},{},{},{},{}]}}"#,
        chain("ip", "filter", "forward", "drop"),
        chain("inet", "mine", "forward", "drop"),
        chain("inet", "mine", "input", "drop"),
        chain("ip", "filter", "input", "drop"),
        chain("inet", "open", "forward", "accept"),
        chain("inet", "wgrest", "forward", "drop"),
    );
    let drop = |table: &str| FirewallFound::Drop {
        table: table.to_owned(),
        chain: "c".to_owned(),
    };
    let docker = [FirewallFound::Docker { ipv6: false }];
    assert_eq!(
        drops(&listing, &[], "forward"),
        [drop("filter"), drop("mine")]
    );
    assert_eq!(drops(&listing, &docker, "forward"), [drop("mine")]);
    // Docker has no part in what comes in, ufw has.
    assert_eq!(
        drops(&listing, &docker, "input"),
        [drop("mine"), drop("filter")]
    );
    assert_eq!(
        drops(&listing, &[FirewallFound::Ufw], "input"),
        [drop("mine")]
    );
    assert_eq!(
        setting("# x\nDefaultZone = work\n", "DefaultZone").as_deref(),
        Some("work")
    );
}

#[test]
fn a_listed_route_is_the_wanted_one_whatever_metric_the_kernel_gave_it() {
    let listed = RouteFact {
        dest: "::/0".parse().unwrap(),
        device: "wgx7101".to_owned(),
        gateway: None,
        table: 7101,
        protocol: 119,
        metric: 1024,
    };
    let want = PlanRoute {
        table: 7101,
        dest: listed.dest,
        target: Target::Device("wgx7101".to_owned()),
        metric: None,
        src: None,
    };
    assert!(same_route(&ours(&listed), &want));
    let lock = RouteFact {
        device: "lo".to_owned(),
        metric: u32::MAX,
        ..listed
    };
    assert_eq!(ours(&lock).target, Target::Unreachable);
    assert!(!same_route(&ours(&lock), &want));
}

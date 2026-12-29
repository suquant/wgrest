use std::time::Duration;

use wgrest_core::code::Code;
use wgrest_core::model::{Location, Secret};
use wgrest_core::wire::{EngineState, ExitStatus, RefusedChange, Tier};

use super::fake::{cmd, dir, serve, Answer, Fake};
use super::{apps_possible, forget_identity, unit, Client, STATE};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../../../tests/fixtures/ctl/", $name, ".json"))
    };
}

fn answering(name: &str, script: impl Fn(&str) -> Answer + Send + 'static) -> (Client, Fake) {
    let fake = serve(&dir(name).join("fvpn0.ctl"), script);
    let mut client = Client::new(&fake.path);
    client.wait = Some(Duration::from_secs(2));
    (client, fake)
}

fn line(reply: &'static str) -> impl Fn(&str) -> Answer + Send + 'static {
    move |_| Answer::Line(reply.to_owned())
}

fn status_of(name: &str, reply: &'static str) -> ExitStatus {
    answering(name, line(reply)).0.status().unwrap()
}

#[test]
fn every_recorded_reply_is_read() {
    use EngineState::{Connected, Reconnecting, StoppedLocal, StoppedRefused, WaitingNetwork};
    let cases = [
        (
            "a",
            fixture!("status-connected"),
            Connected,
            false,
            Some("smart"),
            Some("Alphaville"),
        ),
        (
            "b",
            fixture!("status-paused"),
            StoppedLocal,
            false,
            Some("aa-alp"),
            None,
        ),
        (
            "c",
            fixture!("status-reconnecting"),
            Reconnecting,
            false,
            Some("aa-alp"),
            None,
        ),
        (
            "d",
            fixture!("status-linked.from-source"),
            Connected,
            true,
            Some("smart"),
            None,
        ),
        (
            "e",
            fixture!("status-stopped_refused.from-source"),
            StoppedRefused,
            false,
            Some("aa-alp"),
            Some("Alphaville"),
        ),
        (
            "f",
            fixture!("status-waiting_network.from-source"),
            WaitingNetwork,
            false,
            Some("smart"),
            None,
        ),
    ];
    for (name, reply, state, linked, chosen, city) in cases {
        let got = status_of(name, reply);
        assert_eq!((got.state, got.linked), (state, linked), "{reply}");
        assert_eq!(
            got.location.as_ref().map(Location::as_str),
            chosen,
            "{reply}"
        );
        assert_eq!(got.city.as_deref(), city, "{reply}");
    }
    let refused = status_of("g", fixture!("status-stopped_refused.from-source"));
    assert_eq!(refused.reason.as_deref(), Some("cp.quota_exceeded"));
    assert_eq!(
        (refused.until, refused.tier),
        (Some(4000), Some(Tier::Free))
    );
    let linked = status_of("h", fixture!("status-linked.from-source"));
    assert_eq!(
        (linked.tier, linked.reason, linked.until),
        (Some(Tier::Premium), None, None)
    );
}

#[test]
fn an_unknown_field_is_skipped_and_an_unknown_word_says_so() {
    let got = status_of(
        "unknown",
        r#"{"ok":true,"new":1,"data":{"state":"dreaming","plan":{"tier":"gold"},"new":{}}}"#,
    );
    assert_eq!(
        (got.state, got.tier, got.linked),
        (EngineState::Unknown, None, false)
    );
}

#[test]
fn a_socket_that_is_not_there_is_an_engine_that_does_not_run() {
    let client = Client::new(dir("missing").join("fvpn0.ctl"));
    assert_eq!(client.status().unwrap().state, EngineState::NotRunning);
    assert_eq!(
        status_of("nr", fixture!("status-not_running")).state,
        EngineState::NotRunning
    );
    assert_eq!(client.locations().unwrap_err().code, Code::ExitNoAnswer);
}

/// `fv` makes both sockets in a folder of its own choice, whatever `--run-dir` says.
#[test]
fn both_sockets_are_where_the_engine_makes_them() {
    let ctl = Client::here().socket;
    assert_eq!(ctl.to_str(), Some("/run/forestvpn/fvpn0.ctl"));
}

#[test]
fn a_reply_that_never_ends_or_never_comes_is_left() {
    for (name, silent) in [("endless", false), ("silent", true)] {
        let (mut client, _fake) = answering(name, move |_| {
            if silent {
                Answer::Silence
            } else {
                Answer::Endless
            }
        });
        client.wait = Some(Duration::from_millis(500));
        let start = std::time::Instant::now();
        assert_eq!(
            client.status().unwrap_err().code,
            Code::ExitNoAnswer,
            "{name}"
        );
        assert!(start.elapsed() < Duration::from_secs(15), "{name}");
    }
    let (client, _fake) = answering("garbled", line("<html>"));
    assert_eq!(client.status().unwrap_err().code, Code::ExitNoAnswer);
}

#[test]
fn a_new_place_needs_the_leave_to_spend_before_the_socket_is_opened() {
    let (client, fake) = answering("spend", line(fixture!("status-reconnecting")));
    let place: Location = "aa-bet".parse().unwrap();
    assert_eq!(
        client.set_location(&place, false).unwrap_err().code,
        Code::FreeConnectionCost
    );
    assert_eq!(fake.asked(), Vec::<String>::new());
    client.set_location(&place, true).unwrap();
    assert_eq!(fake.asked(), [r#"{"cmd":"location_set","loc":"aa-bet"}"#]);
    let (client, _fake) = answering("tier", line(fixture!("location_set-tier")));
    assert_eq!(
        client.set_location(&place, true).unwrap_err().field,
        Some("location")
    );
    let (client, _fake) = answering("nowhere", line(fixture!("location_set-unknown")));
    assert_eq!(
        client.set_location(&place, true).unwrap_err().code,
        Code::NotFound
    );
}

#[test]
fn places_and_a_code_are_read() {
    let (client, _fake) = answering("places", line(fixture!("locations")));
    let places = client.locations().unwrap();
    // A place that is not live is not offered.
    let ids: Vec<_> = places
        .iter()
        .map(|p| (p.id.as_str(), p.min_tier, p.locked))
        .collect();
    assert_eq!(
        ids,
        [
            ("aa-alp", Tier::Free, false),
            ("aa-bet", Tier::Premium, true)
        ]
    );
    let (client, fake) = answering("code", line(fixture!("pair_begin")));
    let pair = client.pair().unwrap();
    assert_eq!(pair.code.expose(), "ABCD1234");
    assert_eq!(pair.open, "https://fvpn.net/add#ABCD1234");
    assert_eq!(pair.until, 1_800_000_600);
    client.pair_end().unwrap();
    assert_eq!(
        fake.asked(),
        [r#"{"cmd":"pair_begin"}"#, r#"{"cmd":"pair_end"}"#]
    );
}

/// No answer is asked for again by the keeper; any other refusal is not.
#[test]
fn a_code_that_forestvpn_could_not_be_asked_for_is_no_answer() {
    let (client, _fake) = answering("away", line(r#"{"ok":false,"error":"unreachable"}"#));
    assert_eq!(client.pair().unwrap_err().code, Code::ExitNoAnswer);
}

const NUMBER: &str = "0123-4567-89ab-cdef-0123-4567-89ab-cdef";

#[test]
fn an_account_number_is_sent_twice_and_a_full_account_is_left_alone() {
    let (client, fake) = answering("link", |line| {
        Answer::Line(match cmd(line).as_str() {
            "link_preview" => fixture!("link_preview.from-source").to_owned(),
            _ => fixture!("link_commit.from-source").to_owned(),
        })
    });
    client.link(&Secret::new(NUMBER.to_owned())).unwrap();
    let asked: Vec<_> = fake.asked().iter().map(|l| cmd(l)).collect();
    assert_eq!(asked, ["link_preview", "link_commit"]);

    let (client, fake) = answering("full", line(fixture!("link_preview-full.from-source")));
    let refusal = client.link(&Secret::new(NUMBER.to_owned())).unwrap_err();
    assert_eq!(refusal.code, Code::AccountFull);
    assert!(!format!("{refusal:?} {client:?}").contains("4567"));
    assert_eq!(fake.asked().len(), 1);
}

#[test]
fn what_is_not_a_number_never_reaches_the_socket() {
    let (client, fake) = answering("junk", line(r#"{"ok":true}"#));
    for junk in [
        "",
        "12\"}",
        "zz",
        "0123-4567",
        &"1".repeat(33),
        &"1".repeat(200),
    ] {
        let refusal = client.link(&Secret::new(junk.to_owned())).unwrap_err();
        assert_eq!(refusal.code, Code::BadRequest, "{junk}");
    }
    assert_eq!(fake.asked(), Vec::<String>::new());
}

#[test]
fn signing_out_of_no_account_is_done() {
    let (client, fake) = answering("out", line(fixture!("redeem-not_linked")));
    client.unlink().unwrap();
    assert_eq!(fake.asked(), [r#"{"cmd":"signout"}"#]);
}

#[test]
fn the_unit_has_mesh_only_with_the_switch() {
    let without = unit(false).args.join(" ");
    assert_eq!(
        without,
        "up --iface fvpn0 --state /var/lib/wgrest/fvpn --run-dir /run/wgrest/fvpn --ctl \
         --pair on-demand --fail-closed --http-port 0 --platform linux --remote-location off"
    );
    assert_eq!(unit(true).args.join(" "), format!("{without} --mesh"));
    assert!(!without.contains("--threads"));
}

#[test]
fn only_two_machines_can_be_an_exit_for_the_apps() {
    for arch in ["x86_64", "aarch64"] {
        assert!(apps_possible(arch, false, false));
        assert!(!apps_possible(arch, true, false));
        assert!(!apps_possible(arch, false, true));
    }
    for arch in ["arm", "x86", "riscv64", "mips", "mips64"] {
        assert!(!apps_possible(arch, false, false), "{arch}");
    }
}

#[test]
fn removing_forestvpn_deletes_only_the_identity_that_wgrest_made() {
    let root = dir("identity");
    let (ours, theirs, link) = (root.join("ours"), root.join("theirs"), root.join("link"));
    for folder in [&ours, &theirs] {
        std::fs::create_dir_all(folder).unwrap();
        std::fs::write(folder.join("identity"), "x").unwrap();
    }
    forget_identity(&ours).unwrap();
    assert!(!ours.exists());
    // A second time there is nothing to do.
    forget_identity(&ours).unwrap();
    // A link to another identity is somebody's own arrangement, also from inside ours.
    std::os::unix::fs::symlink(&theirs, &link).unwrap();
    forget_identity(&link).unwrap();
    std::fs::create_dir_all(&ours).unwrap();
    std::os::unix::fs::symlink(&theirs, ours.join("other")).unwrap();
    forget_identity(&ours).unwrap();
    assert!(link.is_symlink() && theirs.join("identity").exists());
    assert!(unit(false).args.contains(&STATE.to_owned()));
}

// The sentence says at which step the server refused; without one it shows a question mark.
#[test]
fn a_refusal_that_the_engine_does_not_explain_names_the_step() {
    let refusal = super::refusal(Some("something new"));
    assert!(refusal.values.contains_key("step"), "{refusal:?}");
}

#[test]
fn a_refused_change_is_read_and_strange_forms_of_it_are_no_error() {
    let status = |name, note: &str| {
        let reply = format!(
            r#"{{"ok":true,"data":{{"v":1,"state":"connected","details":{{"retry_at":1800000000}},"location":{{"chosen":"nl-ams"}},"plan":{{"tier":"free"}}{note}}}}}"#
        );
        status_of(name, Box::leak((reply + "\n").into_boxed_str()))
    };
    let read = status(
        "rc1",
        r#","refused_change":{"location":"de-fra","code":"cp.quota_exceeded"}"#,
    );
    assert_eq!(
        read.refused_change,
        Some(RefusedChange {
            location: "de-fra".parse().unwrap(),
            code: "cp.quota_exceeded".to_owned(),
            again: None,
        })
    );
    assert_eq!(read.until, Some(1_800_000_000));
    // An engine before 0.38 says nothing of it.
    assert_eq!(status("rc2", "").refused_change, None);
    for (name, note) in [
        ("rc3", r#","refused_change":null"#),
        ("rc4", r#","refused_change":"de-fra""#),
        (
            "rc5",
            r#","refused_change":{"location":"Not A Place","code":"cp.x"}"#,
        ),
    ] {
        let read = status(name, note);
        assert_eq!(read.refused_change, None, "{note}");
        assert_eq!(read.location, Some("nl-ams".parse().unwrap()));
    }
    let odd = status("rc6", r#","refused_change":{"location":"de-fra","code":7}"#);
    assert_eq!(odd.refused_change.unwrap().code, "unknown");
}

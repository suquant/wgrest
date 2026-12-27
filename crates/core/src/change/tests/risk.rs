//! What the table of `risk` in the parent does not hold: edits from outside, routes that come
//! and go with a site, and the name under which the page is open.

use super::*;

const OFFICE: &str = "198.51.100.7";

fn from_office() -> WayIn {
    WayIn::Address(OFFICE.parse().unwrap())
}

/// A paused site behind which the office lies.
fn site() -> (Bundle, State) {
    let (raw, state) = two();
    let mut new = new_device("office", KeyOrLink::Key(public(9)));
    new.site_lan = vec![net("198.51.100.0/24")];
    let (raw, state) = apply(&raw, &state, &Change::AddDevice(new));
    let id = id(&state, 2);
    apply(&raw, &state, &Change::Pause(Who::Device(id)))
}

#[test]
fn a_site_that_comes_back_takes_the_way_of_who_is_there() {
    let (_, state) = site();
    let resume = Change::Resume(Who::Device(id(&state, 2)));
    let resumed = change(&state, &resume, &ctx()).unwrap();
    assert!(risk(&state, &resumed, &from_office()));
    assert!(!risk(
        &state,
        &resumed,
        &WayIn::Address("203.0.113.9".parse().unwrap())
    ));
    assert!(!risk(&resumed, &resumed, &from_office()));
    let mut stopped = resumed.clone();
    stopped.networks[0].stopped = true;
    assert!(risk(&stopped, &resumed, &from_office()));
}

#[test]
fn a_new_network_on_the_addresses_of_who_asks() {
    let (_, state) = two();
    let add = Change::AddNetwork(NewNetwork {
        range: Some(net("198.51.100.0/24")),
        ..Default::default()
    });
    let new = change(&state, &add, &ctx()).unwrap();
    assert!(risk(&state, &new, &from_office()));
    assert!(!risk(
        &state,
        &new,
        &WayIn::Address("203.0.113.9".parse().unwrap())
    ));
}

#[test]
fn another_server_key_cuts_every_device() {
    let (_, state) = two();
    let mut new = state.clone();
    new.networks[0].key = crate::tunnel::SecretKey::new([9; 32]);
    let phone = WayIn::Network("wg0".parse().unwrap(), id(&state, 0));
    assert!(risk(&state, &new, &phone) && risk(&state, &new, &WayIn::Local));
    assert!(!risk(&state, &new, &from_office()));
}

#[test]
fn a_lan_taken_from_the_site_of_who_asks() {
    let (raw, state) = two();
    let lan = |lans: &[&str]| DeviceEdit {
        site_lan: Some(lans.iter().map(|l| net(l)).collect()),
        ..Default::default()
    };
    let (_, with) = apply(
        &raw,
        &state,
        &edit_of(&id(&state, 0), lan(&["192.168.9.0/24"])),
    );
    let without = change(&with, &edit_of(&id(&state, 0), lan(&[])), &ctx()).unwrap();
    let through = |at| WayIn::Network("wg0".parse().unwrap(), id(&state, at));
    assert!(risk(&with, &without, &through(0)) && risk(&with, &without, &WayIn::Local));
    assert!(!risk(&with, &without, &through(1)));
}

#[test]
fn the_name_under_which_the_page_is_open() {
    let named = |address: &str, certificate: Certificate| {
        let mut state = two().1;
        state.server.address = Some(address.parse().unwrap());
        state.server.certificate = certificate;
        state
    };
    let own = || Certificate::Own;
    // Any other name than the server's is answered with an error; a bare address always works.
    let [old, new] = ["old.example.net", "new.example.net"].map(|n| named(n, own()));
    assert!(risk(&old, &new, &from_office()));
    let [old, new] = ["192.0.2.1", "new.example.net"].map(|n| named(n, own()));
    assert!(!risk(&old, &new, &from_office()));
    let kept = || Certificate::LetsEncrypt("old.example.net".parse().unwrap());
    let [old, new] = ["old.example.net", "new.example.net"].map(|n| named(n, kept()));
    assert!(!risk(&old, &new, &from_office()));
    let behind = || Certificate::proxy("old.example.net 172.20.0.5").unwrap();
    let [old, new] = ["old.example.net", "new.example.net"].map(|n| named(n, behind()));
    assert!(!risk(&old, &new, &from_office()));
}

/// Every change that the table in the parent does not have: from the shell, from the phone it
/// may be about, from the office.
#[test]
fn every_other_change() {
    let (raw, state) = two();
    let (raw, state) = apply(&raw, &state, &Change::Pause(Who::Device(id(&state, 1))));
    let admin = |name: &str| {
        Change::AddAdmin(NewAdmin {
            name: name.parse().unwrap(),
        })
    };
    let (raw, state) = apply(&raw, &state, &admin("rosa"));
    let (raw, state) = apply(&raw, &state, &admin("june"));
    let guest = new_device("guest", KeyOrLink::Link);
    let (raw, state) = apply(&raw, &state, &Change::AddDevice(guest));
    let mut with = ctx();
    with.forestvpn.engine = true;
    with.now.wall = NOW + 50;
    let exit = Change::AddExit(NewExit::ForestVpn(NewForestVpnExit {
        location: "smart".parse().unwrap(),
        when_down: WhenDown::Block,
        devices: vec![id(&state, 0)],
        spend_connection: true,
    }));
    let mut dated = state.clone();
    dated.networks[0].devices[0].ends = Some(NOW + 10);
    let password = || PasswordHash {
        rounds: 600_000,
        salt: [1; 16],
        hash: [2; 32],
    };
    let wg0: IfName = "wg0".parse().unwrap();
    let found = |text: Option<String>| FoundFile {
        hash: Hash([5; 32]),
        network: text.as_ref().and_then(|t| conf::network(&wg0, t).ok()),
        text: text.map(Secret::new),
        commands: vec![],
    };
    let outside = |text: Option<String>| Change::Apply {
        file: "wg0".parse().unwrap(),
        found: found(text),
        seen: Hash([5; 32]),
    };
    let without_phone = {
        let what = Change::Remove(Who::Device(id(&state, 0)));
        text(&apply(&raw, &state, &what).0)
    };
    let renamed = text(&raw).replace("# Name = phone", "# Name = telephone");
    let other = |name: &str| Change::RemoveAdmin(name.into());
    let setup = Setup {
        hash: Hash([1; 32]),
        until: NOW + 100,
    };
    let manual = conf::tests::wg0()
        .replace("10.86.12.1/24, fd4c:91e2:77a0::1/64", "10.7.0.1/24")
        .replace(conf::tests::SERVER_KEY, &key(30));
    let adopt = Change::Adopt {
        file: "wg7".parse().unwrap(),
        found: FoundFile {
            hash: Hash([5; 32]),
            network: conf::network(&"wg7".parse().unwrap(), &manual).ok(),
            text: Some(Secret::new(manual)),
            commands: vec![],
        },
    };
    let (none, own) = ([false; 3], [true, true, false]);
    let table: Vec<(&State, Change, [bool; 3])> = vec![
        (&state, Change::Resume(Who::Device(id(&state, 1))), none),
        (&state, Change::NewLink(id(&state, 2)), none),
        (&state, Change::CancelLink(id(&state, 2)), none),
        (
            &state,
            Change::UseLink {
                code: ctx().secret,
                key: public(9),
            },
            none,
        ),
        (&dated, Change::End(vec![id(&state, 0)]), own),
        (&state, Change::NewAddressSeen(vec![id(&state, 0)]), none),
        (&state, Change::Start("wg0".parse().unwrap()), none),
        (&state, adopt, none),
        (&state, exit, none),
        (&state, outside(Some(renamed)), none),
        (&state, outside(Some(without_phone)), own),
        (&state, outside(None), own),
        (
            &state,
            Change::Undo {
                file: "wg0".parse().unwrap(),
                seen: Hash([5; 32]),
            },
            none,
        ),
        (&state, other("june"), none),
        (&state, Change::RemoveToken("ci".into()), none),
        (
            &state,
            Change::AddToken(NewToken {
                name: "x".parse().unwrap(),
                kind: TokenKind::All,
            }),
            none,
        ),
        (
            &state,
            Change::SetPassword {
                admin: "rosa".into(),
                hash: password(),
            },
            none,
        ),
        (
            &state,
            Change::AdminLink {
                admin: Some("rosa".parse().unwrap()),
                setup,
            },
            none,
        ),
        (&state, Change::EngineSeq(5), none),
    ];
    let ways = [
        WayIn::Local,
        WayIn::Network("wg0".parse().unwrap(), id(&state, 0)),
        from_office(),
    ];
    for (old, what, expected) in table {
        let new = change(old, &what, &with).unwrap();
        let got = ways.clone().map(|way| risk(old, &new, &way));
        assert_eq!(got, expected, "{what:?}");
    }
}

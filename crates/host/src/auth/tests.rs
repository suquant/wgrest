use std::time::Duration;

use wgrest_core::code::{Code, Value};
use wgrest_core::conf;
use wgrest_core::model::{
    Admin, AdminLogin, Admission, Bundle, BundleFile, Device, DeviceKey, Network, PasswordHash,
    Refusal, Secret, Setup, State, Token, TokenKind, TwoStep,
};
use wgrest_core::tunnel::{Now, SecretKey};
use wgrest_core::wire::{Auth, LinkKind, Login, Session, Via};

use super::*;

mod codes;

const HASH: &str = "c1ed10dd943d4eef8def6939efa3b0c416de8657d12e179f8bc99d8eb95288a7";
const PASSWORD: &str = "correct horse battery";
const BOOT: &str = "0b7ad0c1-6e1f-4f63-9a33-3f1a1f0c7e55";
/// The secret of RFC 6238's test values, "12345678901234567890".
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn at(secs: u64) -> Now {
    Now {
        wall: secs,
        boot: Duration::from_secs(secs),
    }
}

/// One round: what these tests are about is who is asked, not how long it takes.
fn stored(text: &str, salt: u8) -> PasswordHash {
    derive(&Secret::new(text.to_owned()), [salt; 16], 1)
}

fn admin(name: &str, salt: u8, two_step: Option<&str>) -> Admin {
    Admin {
        name: name.parse().unwrap(),
        login: AdminLogin::Active {
            password: stored(PASSWORD, salt),
            two_step: two_step.map(|s| s.parse().unwrap()),
            reset: None,
        },
    }
}

fn state() -> State {
    let mut state = State {
        admins: vec![admin("Rosa", 1, None), admin("sam", 2, Some(SECRET))],
        ..State::default()
    };
    state.networks.push(test_network());
    state
}

fn ask(name: &str, password: &str, code: Option<&str>) -> Login {
    Login {
        name: name.to_owned(),
        password: Secret::new(password.to_owned()),
        code: code.map(|c| Secret::new(c.to_owned())),
    }
}

fn from(ip: &str) -> Via {
    Via {
        ip: Some(ip.parse().unwrap()),
        https: true,
        connection: 1,
        host: None,
    }
}

/// Runs the line until the ticket is answered.
fn finish(logins: &mut Logins, state: &State, ticket: u64, now: Now) -> Result<Entered, Refusal> {
    loop {
        let check = logins.next(state).expect("a check is due");
        let mut random = [0; 64];
        random[..8].copy_from_slice(&check.ticket.to_be_bytes());
        random[32..40].copy_from_slice(&(!check.ticket).to_be_bytes());
        let (done, answer) = logins.entered(state, check.run(), random, now);
        if done == ticket {
            return answer;
        }
    }
}

fn enter(
    logins: &mut Logins,
    state: &State,
    login: &Login,
    ip: &str,
    now: Now,
) -> Result<Entered, Refusal> {
    let ticket = logins.login(state, login, Some(&from(ip)), now)?;
    finish(logins, state, ticket, now)
}

fn session(logins: &mut Logins, state: &State, name: &str, ip: &str, now: Now) -> Session {
    let code = (name == "sam").then(|| totp(SECRET, now.wall / 30));
    match enter(
        logins,
        state,
        &ask(name, PASSWORD, code.as_deref()),
        ip,
        now,
    ) {
        Ok(Entered::Session(session)) => session,
        other => panic!("{other:?}"),
    }
}

fn totp(secret: &str, step: u64) -> String {
    format!(
        "{:06}",
        totp_at(&secret.parse::<TwoStep>().unwrap(), step).unwrap()
    )
}

fn code(refused: Result<Entered, Refusal>) -> Code {
    refused.unwrap_err().code
}

#[test]
fn a_password_is_stored_with_its_method_and_count() {
    let short = password(&Secret::new("elevenchars".to_owned()), [7; 16]);
    assert_eq!(short.unwrap_err().code, Code::PasswordShort);
    let kept = password(&Secret::new("twelve chars".to_owned()), [7; 16]).unwrap();
    assert_eq!(kept.rounds, 600_000);
    assert_eq!(kept.salt, [7; 16]);
    // Python: hashlib.pbkdf2_hmac('sha256', b'twelve chars', b'\x07'*16, 600000)
    let salt = "07".repeat(16);
    assert_eq!(
        kept.to_stored(),
        format!("pbkdf2-sha256$600000${salt}${HASH}")
    );
    assert!(verify(&kept, &Secret::new("twelve chars".to_owned())));
    assert!(!verify(&kept, &Secret::new("twelve chars!".to_owned())));
}

#[test]
fn a_right_password_gives_a_session_and_a_wrong_one_or_name_does_not() {
    let (mut logins, state) = (Logins::default(), state());
    let now = at(1000);
    let s = session(&mut logins, &state, "Rosa", "10.0.0.1", now);
    assert_eq!(s.session.expose().len(), 64);
    assert_ne!(s.session, s.cookie);
    assert_eq!(s.until, 1000 + 30 * 24 * 3600);
    let who = logins.session(&s.session, now).unwrap();
    assert_eq!((who.admin.as_str(), who.fresh), ("Rosa", true));
    assert!(logins.page(&s.cookie, now));
    // Neither opens what the other does.
    assert!(!logins.page(&s.session, now));
    assert!(logins.session(&s.cookie, now).is_err());
    // The name is compared without case.
    session(&mut logins, &state, "rOsA", "10.0.0.1", now);
    let wrong = ask("Rosa", "wrong password!", None);
    assert_eq!(
        code(enter(&mut logins, &state, &wrong, "10.0.0.1", now)),
        Code::LoginWrong
    );
    let nobody = ask("nobody", PASSWORD, None);
    assert_eq!(
        code(enter(&mut logins, &state, &nobody, "10.0.0.1", now)),
        Code::LoginWrong
    );
}

#[test]
fn twenty_bad_logins_are_slowed_and_nobody_is_locked_out() {
    let (mut logins, state) = (Logins::default(), state());
    let wrong = ask("Rosa", "wrong password!", None);
    let mut clock = 1000;
    let mut waits = Vec::new();
    let mut tried = 0;
    while tried < 20 {
        match enter(&mut logins, &state, &wrong, "203.0.113.9", at(clock)) {
            Err(r) if r.code == Code::SlowDown => {
                let Some(&Value::Number(wait)) = r.values.get("retry_in") else {
                    panic!("no retry_in");
                };
                waits.push(wait);
                clock += wait;
            }
            other => {
                assert_eq!(code(other), Code::LoginWrong);
                tried += 1;
            }
        }
    }
    assert_eq!(
        waits,
        [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300, 300, 300, 300]
    );
    // Another address is not slowed, and the slowed one gets in once it has waited.
    session(&mut logins, &state, "Rosa", "203.0.113.10", at(clock));
    session(&mut logins, &state, "Rosa", "203.0.113.9", at(clock + 300));
    // After that the count starts again.
    for i in 0..5 {
        let answer = enter(
            &mut logins,
            &state,
            &wrong,
            "203.0.113.9",
            at(clock + 301 + i),
        );
        assert_eq!(code(answer), Code::LoginWrong);
    }
}

#[test]
fn an_ipv6_64_is_one_address_but_each_device_in_the_vpn_is_its_own() {
    let (mut logins, state) = (Logins::default(), state());
    let wrong = ask("Rosa", "wrong password!", None);
    for i in 0..5 {
        let ip = format!("2001:db8:1:2::{i}");
        assert_eq!(
            code(enter(&mut logins, &state, &wrong, &ip, at(1000))),
            Code::LoginWrong
        );
    }
    let same = logins.login(&state, &wrong, Some(&from("2001:db8:1:2::99")), at(1000));
    assert_eq!(same.unwrap_err().code, Code::SlowDown);
    for _ in 0..5 {
        enter(&mut logins, &state, &wrong, "fd4c:91e2:77a0::2", at(1000)).unwrap_err();
    }
    session(&mut logins, &state, "Rosa", "fd4c:91e2:77a0::3", at(1000));
    // A mapped address is the IPv4 address.
    for _ in 0..5 {
        enter(&mut logins, &state, &wrong, "::ffff:203.0.113.5", at(1000)).unwrap_err();
    }
    let same = logins.login(&state, &wrong, Some(&from("203.0.113.5")), at(1000));
    assert_eq!(same.unwrap_err().code, Code::SlowDown);
}

#[test]
fn a_thousand_guessers_do_not_keep_out_the_vpn_or_a_known_address() {
    let (mut logins, state) = (Logins::default(), state());
    session(&mut logins, &state, "Rosa", "198.51.100.7", at(1000));
    let wrong = ask("Rosa", "wrong password!", None);
    let admitted: Vec<u64> = (0..1000)
        .filter_map(|i| {
            let ip = format!("203.0.{}.{}", i / 250, i % 250);
            match logins.login(&state, &wrong, Some(&from(&ip)), at(1001)) {
                Ok(ticket) => Some(ticket),
                Err(r) => {
                    assert_eq!(r.code, Code::SlowDown);
                    None
                }
            }
        })
        .collect();
    // One is checked at a time, which has not begun, and eight may wait.
    assert_eq!(admitted.len(), 8);
    let running = logins.next(&state).unwrap();
    assert!(logins.next(&state).is_none(), "one at a time");
    let right = ask("Rosa", PASSWORD, None);
    let known = logins
        .login(&state, &right, Some(&from("198.51.100.7")), at(1001))
        .unwrap();
    let vpn = logins
        .login(&state, &right, Some(&from("10.86.12.2")), at(1001))
        .unwrap();
    let (_, first) = logins.entered(&state, running.run(), [1; 64], at(1001));
    assert!(first.is_err());
    // From inside the VPN first, then the known address, then the rest.
    for expected in [vpn, known, admitted[1]] {
        let check = logins.next(&state).unwrap();
        assert_eq!(check.ticket, expected);
        logins
            .entered(&state, check.run(), [expected as u8; 64], at(1001))
            .1
            .ok();
    }
}

#[test]
fn an_address_has_one_password_in_the_line() {
    let (mut logins, state) = (Logins::default(), state());
    let wrong = ask("Rosa", "wrong password!", None);
    let via = from("203.0.113.9");
    logins.login(&state, &wrong, Some(&via), at(1)).unwrap();
    let second = logins.login(&state, &wrong, Some(&via), at(1));
    assert_eq!(second.unwrap_err().code, Code::SlowDown);
    let check = logins.next(&state).unwrap();
    let while_checked = logins.login(&state, &wrong, Some(&via), at(1));
    assert_eq!(while_checked.unwrap_err().code, Code::SlowDown);
    logins
        .entered(&state, check.run(), [1; 64], at(1))
        .1
        .unwrap_err();
    logins.login(&state, &wrong, Some(&via), at(1)).unwrap();
}

#[test]
fn a_two_step_code_counts_once() {
    let (mut logins, state) = (Logins::default(), state());
    let ip = "10.0.0.1";
    let now = at(90_000);
    let step = now.wall / 30;
    let with = |c: &str| ask("sam", PASSWORD, Some(c));
    assert_eq!(
        code(enter(
            &mut logins,
            &state,
            &ask("sam", PASSWORD, None),
            ip,
            now
        )),
        Code::CodeNeeded
    );
    assert_eq!(
        code(enter(&mut logins, &state, &with("12345"), ip, now)),
        Code::CodeWrong
    );
    // A wrong password says nothing about the code.
    let wrong = ask("sam", "wrong password!", Some(&totp(SECRET, step)));
    assert_eq!(
        code(enter(&mut logins, &state, &wrong, ip, now)),
        Code::LoginWrong
    );
    assert!(enter(&mut logins, &state, &with(&totp(SECRET, step)), ip, now).is_ok());
    assert_eq!(
        code(enter(
            &mut logins,
            &state,
            &with(&totp(SECRET, step)),
            ip,
            now
        )),
        Code::CodeWrong
    );
    // Nor does the one before it, once a later one was taken.
    assert_eq!(
        code(enter(
            &mut logins,
            &state,
            &with(&totp(SECRET, step - 1)),
            ip,
            now
        )),
        Code::CodeWrong
    );
    assert!(enter(&mut logins, &state, &with(&totp(SECRET, step + 1)), ip, now).is_ok());
    // A restart of the keeper does not let a code in again.
    let mut again = Logins::default();
    again.restore(&logins.save(BOOT), BOOT, &state);
    assert_eq!(
        code(enter(
            &mut again,
            &state,
            &with(&totp(SECRET, step + 1)),
            ip,
            now
        )),
        Code::CodeWrong
    );
}

#[test]
fn a_two_step_code_is_the_one_of_rfc_6238() {
    let secret: TwoStep = SECRET.parse().unwrap();
    for (time, want) in [
        (59, 287_082),
        (1_111_111_109, 81_804),
        (2_000_000_000, 279_037),
    ] {
        assert_eq!(totp_at(&secret, time / 30), Some(want), "{time}");
    }
    let mut logins = Logins::default();
    let typed = |t: &str| Secret::new(t.to_owned());
    for bad in ["28708", "2870820", "28708a", "+87082", ""] {
        assert!(logins.code(&secret, &typed(bad), at(59)).is_err(), "{bad}");
    }
    // One step early or late is taken, two are not.
    assert!(logins.code(&secret, &typed("287082"), at(59 + 60)).is_err());
    assert!(logins.code(&secret, &typed("287082"), at(59 + 30)).is_ok());
}

#[test]
fn a_session_ends_after_7_idle_days_and_after_30_days() {
    let (mut logins, state) = (Logins::default(), state());
    let day = 24 * 3600;
    let s = session(&mut logins, &state, "Rosa", "10.0.0.1", at(1000));
    assert!(!logins.session(&s.session, at(1000 + 901)).unwrap().fresh);
    assert!(logins
        .session(&s.session, at(1000 + 8 * day + 901))
        .is_err());
    assert!(!logins.page(&s.cookie, at(1000 + 8 * day + 901)));
    let s = session(&mut logins, &state, "Rosa", "10.0.0.1", at(1000));
    for d in (6..=30).step_by(6) {
        assert!(
            logins.session(&s.session, at(1000 + d * day)).is_ok(),
            "{d}"
        );
    }
    assert!(logins.session(&s.session, at(1000 + 30 * day + 1)).is_err());
    assert!(!logins.page(&s.cookie, at(1000 + 30 * day + 1)));
}

#[test]
fn a_removed_admin_a_new_password_and_a_removed_token_end_what_they_opened() {
    let (mut logins, mut state) = (Logins::default(), state());
    let now = at(1000);
    state.admins.push(admin("kim", 3, None));
    state
        .tokens
        .push(token_of("wgr_prometheus", TokenKind::Metrics));
    let rosa = session(&mut logins, &state, "Rosa", "10.0.0.1", now);
    let sam = session(&mut logins, &state, "sam", "10.0.0.1", now);
    let kim = session(&mut logins, &state, "kim", "10.0.0.1", now);
    let auths = [
        Auth::Session(rosa.session.clone()),
        Auth::Session(sam.session.clone()),
        Auth::Session(kim.session.clone()),
        Auth::Token(Secret::new("wgr_prometheus".to_owned())),
    ];
    for auth in &auths {
        assert!(logins.alive(&state, auth, now));
    }
    // Rosa is removed, sam gets another password, the token is removed.
    state.admins.remove(0);
    state.admins[0] = admin("sam", 9, Some(SECRET));
    state.tokens.clear();
    let alive: Vec<bool> = auths.iter().map(|a| logins.alive(&state, a, now)).collect();
    assert_eq!(alive, [false, false, true, false]);
    logins.keep(&state);
    assert!(logins.session(&rosa.session, now).is_err());
    assert!(!logins.page(&rosa.cookie, now));
    assert!(logins.session(&sam.session, now).is_err());
    assert!(!logins.page(&sam.cookie, now));
    assert!(logins.session(&kim.session, now).is_ok());
    logins.end("KIM");
    assert!(logins.session(&kim.session, now).is_err());
    assert!(!logins.page(&kim.cookie, now));
}

#[test]
fn an_admin_removed_while_the_password_is_checked_gets_no_session() {
    let (mut logins, mut state) = (Logins::default(), state());
    let via = from("10.0.0.1");
    logins
        .login(&state, &ask("Rosa", PASSWORD, None), Some(&via), at(1))
        .unwrap();
    let check = logins.next(&state).unwrap();
    state.admins.remove(0);
    let (_, answer) = logins.entered(&state, check.run(), [1; 64], at(1));
    assert_eq!(code(answer), Code::LoginWrong);
}

#[test]
fn logout_ends_one_session_and_a_restart_none() {
    let (mut logins, state) = (Logins::default(), state());
    let now = at(1000);
    let one = session(&mut logins, &state, "Rosa", "10.0.0.1", now);
    let two = session(&mut logins, &state, "Rosa", "10.0.0.2", now);
    logins.logout(&one.session);
    assert!(logins.session(&one.session, now).is_err());
    let saved = logins.save(BOOT);
    let text = String::from_utf8(saved.clone()).unwrap();
    for secret in [&two.session, &two.cookie] {
        assert!(!text.contains(secret.expose()), "only hashes are written");
    }
    let mut again = Logins::default();
    again.restore(&saved, BOOT, &state);
    assert_eq!(again.session(&two.session, now).unwrap().admin, "Rosa");
    assert!(again.page(&two.cookie, now));
    again.restore(b"not this", BOOT, &state);
    assert!(again.session(&two.session, now).is_err());
}

#[test]
fn the_password_again_of_a_session_is_slowed_like_a_login() {
    let (mut logins, state) = (Logins::default(), state());
    let via = from("10.0.0.1");
    let typed = |t: &str| Secret::new(t.to_owned());
    let ticket = logins
        .current(&state, "sam", &typed(PASSWORD), Some(&via), at(1))
        .unwrap();
    // No two-step code and no new session.
    assert_eq!(
        finish(&mut logins, &state, ticket, at(1)),
        Ok(Entered::Right)
    );
    for _ in 0..5 {
        let ticket = logins
            .current(&state, "sam", &typed("no"), Some(&via), at(1))
            .unwrap();
        assert_eq!(
            code(finish(&mut logins, &state, ticket, at(1))),
            Code::LoginWrong
        );
    }
    let sixth = logins.current(&state, "sam", &typed("no"), Some(&via), at(1));
    assert_eq!(sixth.unwrap_err().code, Code::SlowDown);
}

#[test]
fn a_preset_password_gives_the_code_of_a_first_login_and_no_session() {
    let (mut logins, mut state) = (Logins::default(), state());
    state.admins = vec![Admin {
        name: "admin".parse().unwrap(),
        login: AdminLogin::Preset {
            password: stored(PASSWORD, 4),
            until: 2000,
        },
    }];
    let login = ask("admin", PASSWORD, None);
    let entered = enter(&mut logins, &state, &login, "10.0.0.1", at(1000)).unwrap();
    let Entered::Choose {
        admin,
        code: link,
        setup,
    } = entered
    else {
        panic!("{entered:?}");
    };
    assert_eq!(admin.as_str(), "admin");
    assert_eq!(
        setup,
        Setup {
            hash: digest(&link),
            until: 2000
        }
    );
    assert_eq!(
        code(enter(&mut logins, &state, &login, "10.0.0.1", at(2000))),
        Code::LoginWrong
    );
}

#[test]
fn a_link_is_found_until_it_is_used_or_ends() {
    let mut state = state();
    let secret = link([5; 32]);
    assert_eq!(secret.expose(), "05".repeat(32));
    let setup = Setup {
        hash: digest(&secret),
        until: 100,
    };
    let gone = |state: &State, now| find(state, &secret, at(now)).unwrap_err().code;
    assert_eq!(gone(&state, 1), Code::LinkGone);
    state.networks[0].devices[0].admission = Admission::Waiting(Some(setup));
    let found = find(&state, &secret, at(99)).unwrap();
    assert_eq!(found.device.as_ref().map(|d| d.as_str()), Some("k7m2q9x4"));
    assert_eq!(found.info.kind, LinkKind::Device);
    assert_eq!(found.info.name.as_deref(), Some("Phone"));
    assert_eq!(found.info.until, 100);
    assert_eq!(gone(&state, 100), Code::LinkGone);
    // Used: the device has its key and the link is not there.
    state.networks[0].devices[0].admission = test_network().devices[0].admission.clone();
    assert_eq!(gone(&state, 1), Code::LinkGone);
    state.admins[0].login = AdminLogin::Invited(setup);
    assert_eq!(
        find(&state, &secret, at(1)).unwrap().info.kind,
        LinkKind::Welcome
    );
    state.admins[0] = admin("Rosa", 1, None);
    if let AdminLogin::Active { reset, .. } = &mut state.admins[0].login {
        *reset = Some(setup);
    }
    assert_eq!(
        find(&state, &secret, at(1)).unwrap().info.kind,
        LinkKind::Password
    );
}

#[test]
fn a_watch_code_ends_with_its_link() {
    let (mut logins, mut state) = (Logins::default(), state());
    let device = state.networks[0].devices[0].id.clone();
    let key = SecretKey::new([8; 32]).public().unwrap();
    let watch = logins.watch(device.clone(), key, 100, [3; 32], at(1));
    assert_eq!(logins.watched(&state, &watch, at(99)).unwrap(), device);
    assert_eq!(
        logins.watched(&state, &watch, at(100)).unwrap_err().code,
        Code::LinkGone
    );
    let other = link([4; 32]);
    assert!(logins.watched(&state, &other, at(1)).is_err());
    let mut again = Logins::default();
    again.restore(&logins.save(BOOT), BOOT, &state);
    assert!(again.watched(&state, &watch, at(1)).is_ok());
    // A replaced key, a pause and a removal end it at once.
    state.networks[0].devices[0].admission = Admission::Waiting(None);
    assert!(logins.watched(&state, &watch, at(1)).is_err());
    state.networks[0].devices.clear();
    assert!(logins.watched(&state, &watch, at(1)).is_err());
}

#[test]
fn a_token_is_known_by_its_hash() {
    let mut state = state();
    state.tokens.push(token_of("wgr_abc", TokenKind::All));
    let found = token(&state, &Secret::new("wgr_abc".to_owned())).unwrap();
    assert_eq!(found, ("ci".to_owned(), TokenKind::All));
    for wrong in ["wgr_abd", "abc", ""] {
        assert!(
            token(&state, &Secret::new(wrong.to_owned())).is_err(),
            "{wrong}"
        );
    }
}

fn token_of(text: &str, kind: TokenKind) -> Token {
    Token {
        name: "ci".parse().unwrap(),
        kind,
        hash: digest(&Secret::new(text.to_owned())),
        made: 1,
    }
}

/// The contract's network with one device.
fn test_network() -> Network {
    let text = include_str!("../../../../tests/contract/files/wg0.conf");
    let name: BundleFile = "wireguard/wg0.conf".parse().unwrap();
    let bundle = Bundle {
        format: Bundle::FORMAT,
        wgrest: "3.0.0".into(),
        made: 0,
        files: [(name, Secret::new(text.to_owned()))].into(),
        rest: Default::default(),
    };
    let mut network = conf::state(&bundle).0.networks.remove(0);
    network.devices = vec![Device {
        id: "k7m2q9x4".parse().unwrap(),
        name: "Phone".parse().unwrap(),
        person: None,
        note: None,
        access: Default::default(),
        dns: Default::default(),
        exit: Default::default(),
        ends: None,
        address4: None,
        address6: None,
        site_lan: Vec::new(),
        endpoint: None,
        keepalive: 0,
        old_address: None,
        admission: Admission::Active(DeviceKey {
            public: SecretKey::new([8; 32]).public().unwrap(),
            shared: None,
        }),
    }];
    network
}

#[test]
fn a_used_setup_link_opens_a_session_and_an_invitation_takes_no_password() {
    let (mut logins, mut state) = (Logins::default(), state());
    let now = at(1000);
    let opened = logins.enter(&state, "rosa", [6; 64], now).unwrap();
    assert_eq!(logins.session(&opened.session, now).unwrap().admin, "Rosa");
    state.admins[0].login = AdminLogin::Invited(Setup {
        hash: digest(&link([1; 32])),
        until: 2000,
    });
    assert!(logins.enter(&state, "Rosa", [7; 64], now).is_err());
    assert!(logins.enter(&state, "nobody", [7; 64], now).is_err());
    let answer = enter(
        &mut logins,
        &state,
        &ask("Rosa", PASSWORD, None),
        "10.0.0.1",
        now,
    );
    assert_eq!(code(answer), Code::LoginWrong);
}

#[test]
fn old_misses_are_forgotten() {
    let (mut logins, state) = (Logins::default(), state());
    let wrong = ask("Rosa", "wrong password!", None);
    for clock in [1, 1, 1, 1, 3602, 3602, 3602, 3602, 3602] {
        let answer = enter(&mut logins, &state, &wrong, "203.0.113.9", at(clock));
        assert_eq!(code(answer), Code::LoginWrong);
    }
}

#[test]
fn what_is_kept_in_memory_has_an_end() {
    let (mut logins, state) = (Logins::default(), state());
    let open = |logins: &mut Logins, i: u64| {
        let mut random = [0; 64];
        random[..8].copy_from_slice(&i.to_be_bytes());
        random[32..40].copy_from_slice(&(!i).to_be_bytes());
        logins.enter(&state, "Rosa", random, at(i)).unwrap()
    };
    let first = open(&mut logins, 1);
    let second = open(&mut logins, 2);
    logins.session(&first.session, at(3)).unwrap();
    for i in 4..4 + 255 {
        open(&mut logins, i);
    }
    // The one unused the longest made room.
    assert!(logins.session(&second.session, at(300)).is_err());
    assert!(logins.session(&first.session, at(300)).is_ok());

    let wrong = ask("Rosa", "wrong password!", None);
    for _ in 0..5 {
        enter(&mut logins, &state, &wrong, "203.0.113.9", at(1000)).unwrap_err();
    }
    for i in 0..4096 {
        let ip = format!("100.64.{}.{}", i / 256, i % 256);
        enter(&mut logins, &state, &wrong, &ip, at(1000 + 1)).unwrap_err();
    }
    assert_eq!(logins.misses.len(), 4096);
    assert!(!logins.misses.contains_key(&"203.0.113.9".parse().unwrap()));
}

#[test]
fn a_name_that_is_not_there_takes_as_long_as_any_other() {
    let (mut logins, mut state) = (Logins::default(), state());
    // A stored password keeps its count of rounds, so two admins can differ.
    state.admins[0].login = AdminLogin::Active {
        password: derive(&Secret::new(PASSWORD.to_owned()), [1; 16], 600_000),
        two_step: None,
        reset: None,
    };
    state.admins.push(Admin {
        name: "kim".parse().unwrap(),
        login: AdminLogin::Invited(Setup {
            hash: digest(&link([1; 32])),
            until: 2000,
        }),
    });
    for name in ["Rosa", "sam", "kim", "nobody"] {
        let login = ask(name, "wrong password!", None);
        logins.login(&state, &login, None, at(1)).unwrap();
        let check = logins.next(&state).unwrap();
        let begun = std::time::Instant::now();
        let checked = check.run();
        // 600,000 rounds take 70 ms on a fast machine, sam's one round some microseconds.
        assert!(begun.elapsed() > Duration::from_millis(10), "{name}");
        let (_, answer) = logins.entered(&state, checked, [1; 64], at(1));
        assert_eq!(code(answer), Code::LoginWrong);
    }
}

#[test]
fn a_code_stays_used_when_one_of_another_secret_is_taken() {
    let mut logins = Logins::default();
    let secret = |t: &str| t.parse::<TwoStep>().unwrap();
    let other = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let now = at(90_000);
    let typed = |s: &str| Secret::new(totp(s, now.wall / 30));
    let mut take = |s: &str| logins.code(&secret(s), &typed(s), now).is_ok();
    assert!(take(SECRET));
    assert!(take(other));
    assert!(!take(SECRET));
    // What is over is not kept: a link's owner may try as many secrets as he likes.
    let later = at(90_000 + 90);
    let code = Secret::new(totp(SECRET, later.wall / 30));
    assert!(logins.code(&secret(SECRET), &code, later).is_ok());
    assert_eq!(logins.kept.used.len(), 1);
}

#[test]
fn a_web_that_lies_about_addresses_cannot_fill_the_memory() {
    let (mut logins, state) = (Logins::default(), state());
    let login = ask("Rosa", "wrong password!", None);
    for i in 2..1000 {
        let via = from(&format!("fd4c:91e2:77a0::{i:x}"));
        let _ = logins.login(&state, &login, Some(&via), at(1));
    }
    assert_eq!(logins.line.len(), 64);
    let mut logins = Logins::default();
    let long = "a".repeat(1025);
    for login in [
        ask(&long, PASSWORD, None),
        ask("Rosa", &long, None),
        ask("Rosa", PASSWORD, Some(&long)),
    ] {
        let refused = logins.login(&state, &login, None, at(1));
        assert_eq!(refused.unwrap_err().code, Code::BadRequest);
    }
    let refused = logins.current(&state, "Rosa", &Secret::new(long.clone()), None, at(1));
    assert_eq!(refused.unwrap_err().code, Code::BadRequest);
    // So none is set that could not be typed at a login.
    let refused = password(&Secret::new(long), [1; 16]);
    assert_eq!(refused.unwrap_err().code, Code::BadRequest);
    assert!(password(&Secret::new("a".repeat(1024)), [1; 16]).is_ok());
}

#[test]
fn a_reboot_and_an_edit_while_the_keeper_was_away_end_sessions() {
    let (mut logins, mut state) = (Logins::default(), state());
    let rosa = session(&mut logins, &state, "Rosa", "10.0.0.1", at(90_000));
    let sam = session(&mut logins, &state, "sam", "10.0.0.1", at(90_000));
    let saved = logins.save(BOOT);
    // A container keeps its /run through a reboot, and the time since boot starts again.
    let mut again = Logins::default();
    again.restore(&saved, "another boot", &state);
    assert!(again.session(&rosa.session, at(60)).is_err());
    assert!(!again.page(&rosa.cookie, at(90_001)));
    // Rosa was taken out of the file by hand before the keeper came back.
    state.admins.remove(0);
    again.restore(&saved, BOOT, &state);
    assert!(again.session(&rosa.session, at(90_001)).is_err());
    assert!(!again.page(&rosa.cookie, at(90_001)));
    assert!(again.session(&sam.session, at(90_001)).is_ok());
}

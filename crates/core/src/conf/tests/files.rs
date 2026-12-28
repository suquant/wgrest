//! Real-world files: read, written back byte for byte, and one device edited at a time.

use super::*;
use crate::change::tests::{ctx, edit_of};
use crate::change::{change, write};
use crate::model::{Change, DeviceEdit, Etag, KeyOrLink, NetworkEdit, Who};

const FILES: [(&str, &str, [&str; 2]); 3] = [
    (
        "wg-easy",
        include_str!("wg-easy.conf"),
        ["Rosa phone", "Attic TV"],
    ),
    ("pivpn", include_str!("pivpn.conf"), ["rosa", "attic"]),
    ("hand", include_str!("hand.conf"), ["the office", ""]),
];

fn shapes(text: &str) -> [String; 3] {
    [
        text.to_owned(),
        text.replace('\n', "\r\n"),
        text.trim_end().to_owned(),
    ]
}

fn wg(raw: &Bundle) -> &str {
    raw.files[&"wireguard/wg0.conf".parse().unwrap()].expose()
}

#[test]
fn every_file_is_written_back_byte_for_byte() {
    for (_, text, _) in FILES {
        for text in shapes(text) {
            assert_eq!(parse(&text).unwrap().to_string(), text);
        }
    }
}

#[test]
fn names_come_from_what_other_programs_wrote() {
    for (program, text, names) in FILES {
        for text in shapes(text) {
            let (state, broken) = state(&bundle(&[("wireguard/wg0.conf", &text)]));
            assert_eq!(broken, [], "{program}");
            for (device, name) in state.networks[0].devices.iter().zip(names) {
                assert_eq!(device.name.as_str(), name, "{program}");
            }
        }
    }
}

/// The lines that are in one text and not in the other.
fn changed(a: &str, b: &str) -> (Vec<String>, Vec<String>) {
    let mut left: Vec<String> = a.split_inclusive('\n').map(str::to_owned).collect();
    let mut right = Vec::new();
    for line in b.split_inclusive('\n') {
        match left.iter().position(|l| l.trim_end() == line.trim_end()) {
            Some(i) => {
                left.remove(i);
            }
            None => right.push(line.trim_end().to_owned()),
        }
    }
    (
        left.iter().map(|l| l.trim_end().to_owned()).collect(),
        right,
    )
}

fn run(raw: &Bundle, what: &Change) -> Bundle {
    let (old, _) = state(raw);
    let new = change(&old, what, &ctx()).unwrap();
    let out = write(raw, &old, &new, what).unwrap();
    let (read, broken) = state(&out);
    assert_eq!(broken, []);
    assert_eq!(read, new, "the file says what was decided");
    out
}

fn moved(range: &str) -> Change {
    Change::EditNetwork {
        name: "wg0".parse().unwrap(),
        etag: Etag::Any,
        edit: NetworkEdit {
            range: Some(range.parse().unwrap()),
            ..Default::default()
        },
    }
}

/// The shortest of three times to write one change of a file of so many devices, every other
/// one of which is Rosa's.
fn time_to_write(devices: u16, what: &Change) -> std::time::Duration {
    let mut text = wg0().replace("10.86.12.1/24", "10.86.0.1/16");
    for n in 1..devices {
        let mut secret = [2; 32];
        secret[8..10].copy_from_slice(&n.to_be_bytes());
        let public = crate::tunnel::SecretKey::new(secret).public().unwrap();
        let [high, low] = (n + 1).to_be_bytes();
        let person = if n % 2 == 0 { "# Person = Rosa\n" } else { "" };
        text += &format!(
            "\n[Peer]\n# Name = d{n}\n{person}PublicKey = {public}\nAllowedIPs = 10.86.{high}.{low}/32\n"
        );
    }
    let raw = bundle(&[("wireguard/wg0.conf", &text)]);
    let (old, _) = state(&raw);
    let new = change(&old, what, &ctx()).unwrap();
    let times = (0..3).map(|_| {
        let start = std::time::Instant::now();
        let out = write(&raw, &old, &new, what).unwrap();
        let took = start.elapsed();
        assert_eq!(state(&out).0, new);
        took
    });
    times.min().unwrap()
}

// The thread that repairs the tunnels does this too, and does nothing else meanwhile. Work that
// grows with the square of the devices would take 64 times as long for eight times as many; a busy
// machine alone makes it no three times as long as it should be.
#[test]
fn a_file_of_many_devices_is_changed_in_a_time_that_grows_as_they_do() {
    let person = Change::Remove(Who::Person("Rosa".to_owned()));
    for what in [moved("10.87.0.0/16"), person] {
        let look = |_| (time_to_write(500, &what), time_to_write(4000, &what));
        // Looked at again only if other work got in between.
        assert!(
            (0..4).map(look).any(|(few, many)| many < few * 24),
            "{what:?}"
        );
    }
}

/// What `pivpn -off rosa` makes of the file: its mark before each line, the names' lines too.
fn switched_off_by_pivpn(text: &str) -> String {
    let mut inside = false;
    let lines = text.split_inclusive('\n').map(|line| {
        inside |= line.contains("### begin rosa ###");
        let marked = if inside { "#[disabled] " } else { "" };
        inside &= !line.contains("### end rosa ###");
        format!("{marked}{line}")
    });
    lines.collect()
}

// Else its address goes to the next new device, and switching it on again breaks both.
#[test]
fn a_device_that_pivpn_switched_off_is_a_paused_one() {
    for text in shapes(include_str!("pivpn.conf")) {
        let off = switched_off_by_pivpn(&text);
        assert_eq!(parse(&off).unwrap().to_string(), off);
        let raw = bundle(&[("wireguard/wg0.conf", &off)]);
        let (read, broken) = state(&raw);
        assert_eq!(broken, []);
        let names: Vec<_> = read.networks[0]
            .devices
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(names, ["rosa", "attic"]);
        let [rosa, attic] = &read.networks[0].devices[..] else {
            panic!("two devices");
        };
        assert!(matches!(rosa.admission, Admission::Paused { .. }));
        assert!(matches!(attic.admission, Admission::Active(_)));
        assert_eq!(rosa.address4, Some([10, 6, 0, 2].into()));

        let who = || Who::Device(rosa.id.clone());
        assert_eq!(wg(&run(&raw, &Change::Resume(who()))), text);
        let removed = run(&raw, &Change::Remove(who()));
        assert!(!wg(&removed).contains("rosa") && !wg(&removed).contains("[disabled]"));
        let edit = DeviceEdit {
            name: Some("Renamed".parse().unwrap()),
            ..Default::default()
        };
        let renamed = run(&raw, &edit_of(&rosa.id, edit));
        assert_eq!(changed(&off, wg(&renamed)).0, [""; 0]);
        // `pivpn -on` takes away its own mark only: what was changed meanwhile comes along.
        let edit = DeviceEdit {
            address: Some([10, 6, 0, 77].into()),
            person: Some(Some("Rosa".parse().unwrap())),
            ..Default::default()
        };
        let moved = run(&raw, &edit_of(&rosa.id, edit));
        let on = wg(&moved).replace("#[disabled] ", "");
        let (read, broken) = state(&bundle(&[("wireguard/wg0.conf", &on)]));
        assert_eq!(broken, []);
        let rosa = &read.networks[0].devices[0];
        assert!(matches!(rosa.admission, Admission::Active(_)));
        assert_eq!(rosa.address4, Some([10, 6, 0, 77].into()));
        assert!(rosa.person.is_some());
    }
}

/// PiVPN's mark stands before ours then.
#[test]
fn a_paused_device_that_pivpn_switched_off_too_is_still_there() {
    for text in shapes(include_str!("pivpn.conf")) {
        let raw = bundle(&[("wireguard/wg0.conf", &text)]);
        let id = state(&raw).0.networks[0].devices[0].id.clone();
        let who = || Who::Device(id.clone());
        let paused = wg(&run(&raw, &Change::Pause(who()))).to_owned();
        let both = switched_off_by_pivpn(&paused);
        assert!(both.contains("#[disabled] #~ [Peer]"), "{both}");
        let raw = bundle(&[("wireguard/wg0.conf", &both)]);
        let (read, broken) = state(&raw);
        assert_eq!(broken, []);
        let [rosa, attic] = &read.networks[0].devices[..] else {
            panic!("two devices");
        };
        assert_eq!((rosa.name.as_str(), attic.name.as_str()), ("rosa", "attic"));
        assert!(matches!(rosa.admission, Admission::Paused { .. }));
        assert_eq!(rosa.address4, Some([10, 6, 0, 2].into()));
        // What is written meanwhile has both marks, so either program can take its own away.
        let edit = DeviceEdit {
            address: Some([10, 6, 0, 77].into()),
            person: Some(Some("Rosa".parse().unwrap())),
            ..Default::default()
        };
        let moved = run(&raw, &edit_of(&rosa.id, edit));
        let on = wg(&moved).replace("#[disabled] ", "");
        let (read, broken) = state(&bundle(&[("wireguard/wg0.conf", &on)]));
        assert_eq!(broken, []);
        let left = &read.networks[0].devices[0];
        assert!(matches!(left.admission, Admission::Paused { .. }));
        assert_eq!(left.address4, Some([10, 6, 0, 77].into()));
        assert!(left.person.is_some());
        // Resumed in the page, it is on for both.
        let resumed = run(&raw, &Change::Resume(Who::Device(rosa.id.clone())));
        assert!(!wg(&resumed).contains("[disabled]") && !wg(&resumed).contains("#~"));
        let (read, broken) = state(&resumed);
        assert_eq!(broken, []);
        assert!(matches!(
            read.networks[0].devices[0].admission,
            Admission::Active(_)
        ));
    }
}

#[test]
fn one_device_edited_changes_no_other_line() {
    for (program, text, _) in FILES {
        for text in shapes(text) {
            let raw = bundle(&[("wireguard/wg0.conf", &text)]);
            let id = state(&raw).0.networks[0].devices[0].id.clone();
            let edit = DeviceEdit {
                name: Some("Renamed".parse().unwrap()),
                ..Default::default()
            };
            let renamed = run(&raw, &edit_of(&id, edit));
            let (gone, new) = changed(&text, wg(&renamed));
            assert!(gone.is_empty(), "{program}: {gone:?}");
            assert_eq!(new, ["# Name = Renamed"], "{program}");

            let paused = run(&raw, &Change::Pause(Who::Device(id.clone())));
            let resumed = run(&paused, &Change::Resume(Who::Device(id.clone())));
            assert_eq!(wg(&resumed), text, "{program}: paused and back");

            let removed = run(&raw, &Change::Remove(Who::Device(id.clone())));
            let (_, new) = changed(&text, wg(&removed));
            assert!(new.is_empty(), "{program}: {new:?}");
            assert_eq!(
                state(&removed).0.networks[0].devices.len(),
                state(&raw).0.networks[0].devices.len() - 1
            );
            assert!(
                !wg(&removed).contains("J5lQOTrINoHqX87PtidpqUnh4mu934C3cTQHbpeT8ww="),
                "{program}"
            );
            let lower = wg(&removed).to_lowercase();
            assert!(
                !lower.contains("rosa") || program == "hand",
                "{program}: {lower}"
            );
        }
    }
}

#[test]
fn a_paused_device_is_nothing_to_other_programs() {
    let raw = bundle(&[("wireguard/wg0.conf", include_str!("pivpn.conf"))]);
    let id = state(&raw).0.networks[0].devices[0].id.clone();
    let paused = run(&raw, &Change::Pause(Who::Device(id)));
    for line in wg(&paused).lines() {
        let seen = line.split('#').next().unwrap().trim();
        assert!(!seen.contains("J5lQOTrI"), "{line}");
    }
    assert!(!wg(&paused).contains("\n[Peer]\nPublicKey = J5"));
}

fn network_of(text: &str) -> crate::model::Network {
    let (state, broken) = state(&bundle(&[("wireguard/wg0.conf", text)]));
    assert_eq!(broken, [], "{text}");
    state.networks[0].clone()
}

/// Two devices, with some lines of a person between them.
fn between(comment: &str) -> String {
    format!(
        "{}\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.86.12.2/32\n{comment}[Peer]\n\
         PublicKey = {}\nAllowedIPs = 10.86.12.3/32\n",
        wg0(),
        key(3),
        key(4)
    )
}

#[test]
fn what_a_person_wrote_between_two_devices_belongs_to_neither() {
    for comment in [
        "\n# ===== the office =====\n\n",
        "\n# [Peer]\n# Name = Bob\n# PublicKey = old\n# AllowedIPs = 10.86.12.9/32\n\n",
        "# [Peer]\n# Name = Bob\n# PublicKey = old\n\n",
        "\n# rent = paid until May\n\n",
    ] {
        let text = between(comment);
        let raw = bundle(&[("wireguard/wg0.conf", &text)]);
        let first = &network_of(&text).devices[0];
        assert_eq!(first.name.as_str(), first.id.as_str(), "{comment}");
        let what = Who::Device(first.id.clone());
        for change in [Change::Pause(what.clone()), Change::Remove(what)] {
            let out = run(&raw, &change);
            assert!(
                wg(&out).contains(comment.trim()),
                "{change:?}: {}",
                wg(&out)
            );
        }
        let named = DeviceEdit {
            name: Some("Ann".parse().unwrap()),
            ..Default::default()
        };
        let out = run(&raw, &edit_of(&first.id, named));
        assert_eq!(
            changed(&text, wg(&out)),
            (vec![], vec!["# Name = Ann".into()])
        );
    }
}

#[test]
fn a_comment_right_above_a_device_is_its_name_and_stays_with_it() {
    let text = between("# laptop\n");
    let net = network_of(&text);
    assert_eq!(net.devices[1].name.as_str(), "laptop");
    let raw = bundle(&[("wireguard/wg0.conf", &text)]);
    let first = Who::Device(net.devices[0].id.clone());
    for what in [Change::Pause(first.clone()), Change::Remove(first)] {
        let out = run(&raw, &what);
        assert!(wg(&out).contains("\n# laptop\n[Peer]\n"), "{}", wg(&out));
    }
    let second = run(
        &raw,
        &Change::Remove(Who::Device(net.devices[1].id.clone())),
    );
    assert!(!wg(&second).contains("laptop"));
}

#[test]
fn a_removed_device_takes_only_its_own_name_along() {
    let text = between("\n# ---- office ----\n# second floor\n").replace(
        &format!("second floor\n[Peer]\nPublicKey = {}", key(4)),
        &format!("second floor\n[Peer]\n# laptop\nPublicKey = {}", key(4)),
    );
    let net = network_of(&text);
    assert_eq!(net.devices[1].name.as_str(), "laptop");
    let raw = bundle(&[("wireguard/wg0.conf", &text)]);
    let out = run(
        &raw,
        &Change::Remove(Who::Device(net.devices[1].id.clone())),
    );
    assert!(
        wg(&out).ends_with("# ---- office ----\n# second floor\n"),
        "{}",
        wg(&out)
    );
}

fn broken_at(text: &str) -> u32 {
    let (state, broken) = state(&bundle(&[("wireguard/wg0.conf", text)]));
    assert!(state.networks.is_empty(), "{text}");
    broken[0].line
}

#[test]
fn a_file_is_read_as_wg_and_wg_quick_read_it() {
    // `wg` drops every space of a line, and of a setting that stands twice the last one counts.
    let text = format!(
        "{}[ Peer ]\nPublicKey = {}\nPublic Key = {}\nAllowed IPs = 10.86.12.2/32\n",
        wg0(),
        key(3),
        key(4)
    );
    let device = network_of(&text).devices[0].clone();
    assert_eq!(
        render::device_key(&device).unwrap().public.to_string(),
        key(4)
    );
    assert_eq!(device.address4, Some("10.86.12.2".parse().unwrap()));
    let raw = bundle(&[("wireguard/wg0.conf", &text)]);
    let edit = DeviceEdit {
        address: Some("10.86.12.7".parse().unwrap()),
        ..Default::default()
    };
    let out = run(&raw, &edit_of(&device.id, edit));
    assert_eq!(wg(&out).matches("IPs").count(), 1);
    // `wg-quick` takes any case, and would write its own file over the devices that are off.
    let saving = wg0().replace("ListenPort", "SaveConfig = TRUE\nListenPort");
    assert_eq!(broken_at(&saving), 6);
}

#[test]
fn a_setting_behind_a_hidden_block_is_not_lost() {
    // For `wg` the last line is still one of the device above.
    let text = format!(
        "{}[Peer]\nPublicKey = {}\n#~ [Peer]\n#~ PublicKey = {}\n#~ AllowedIPs = 10.86.12.3/32\n\
         AllowedIPs = 10.86.12.2/32\n",
        wg0(),
        key(3),
        key(4)
    );
    assert_eq!(broken_at(&text), 13);
}

#[test]
fn two_devices_with_one_address_make_a_file_invalid() {
    let two = |a: &str, b: &str| {
        format!(
            "{}[Peer]\nPublicKey = {}\nAllowedIPs = {a}\n#~ [Peer]\n#~ PublicKey = {}\n#~ AllowedIPs = {b}\n",
            wg0(),
            key(3),
            key(4)
        )
    };
    for (a, b) in [
        ("10.86.12.2/32", "10.86.12.2/32"),
        (
            "fd4c:91e2:77a0::2/128",
            "10.86.12.3/32, fd4c:91e2:77a0::2/128",
        ),
        ("10.86.12.2/32, 10.86.12.3/32", "10.86.12.3/32"),
    ] {
        assert_eq!(broken_at(&two(a, b)), 12, "{a} {b}");
    }
    assert_eq!(
        network_of(&two("10.86.12.2, 10.86.12.2/32", "10.86.12.3"))
            .devices
            .len(),
        2
    );
}

/// A piece of a file as a person may write it; `n` makes keys and addresses differ.
fn piece(kind: u8, n: u8) -> String {
    let device = format!("PublicKey = {}\nAllowedIPs = 10.86.12.{n}/32\n", key(n));
    match kind {
        0 => format!("[Peer]\n{device}"),
        1 => format!("[Peer]\n# Name = d{n}\n{device}"),
        2 => format!("# d{n}\n[Peer]\n{device}"),
        3 => format!("### begin d{n} ###\n[Peer]\n{device}### end d{n} ###\n"),
        4 => format!("\n# Client: d{n} (0c3b)\n[Peer]\n{device}"),
        5 => format!(
            "[Peer] # d{n}\n  PublicKey={}  # key\n\nAllowed IPs = 10.86.12.{n}\n",
            key(n)
        ),
        6 => format!("[Peer]\n# d{n}\n{device}PersistentKeepalive = 25\n# moves a lot\n"),
        7 => format!(
            "#~ [Peer]\n#~ # Name = d{n}\n#~ # State = paused\n#~ PublicKey = {}\n",
            key(n)
        ),
        8 => format!("\n# [Peer]\n# Name = old{n}\n# PublicKey = x\n\n"),
        9 => format!("\n# ==== group {n} ====\n\n"),
        10 => format!("\n# a word {n}\n# and = one more\n"),
        _ => "\n".to_owned(),
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn whatever_a_person_wrote_one_change_touches_one_device(
        kinds in proptest::collection::vec(0u8..12, 1..9), pick: usize, crlf: bool,
    ) {
        let pieces = (2u8..).zip(&kinds).map(|(n, k)| piece(*k, n)).collect::<String>();
        let mut text = wg0() + &pieces;
        if crlf {
            text = text.replace('\n', "\r\n");
        }
        let raw = bundle(&[("wireguard/wg0.conf", &text)]);
        let (old, broken) = state(&raw);
        proptest::prop_assert_eq!(broken, []);
        let devices = &old.networks[0].devices;
        let keys = pieces.lines().filter(|l| !l.contains("Key = x") && l.contains("PublicKey")).count();
        proptest::prop_assert_eq!(devices.len(), keys);
        proptest::prop_assume!(!devices.is_empty());
        let device = &devices[pick % devices.len()];
        let who = || Who::Device(device.id.clone());

        let edit = DeviceEdit { note: Some(Some("new".parse().unwrap())), ..Default::default() };
        let (gone, new) = changed(&text, wg(&run(&raw, &edit_of(&device.id, edit))));
        proptest::prop_assert_eq!(gone.len(), 0);
        proptest::prop_assert_eq!(new.len(), 1);

        if matches!(device.admission, Admission::Active(_)) {
            let paused = run(&raw, &Change::Pause(who()));
            let resumed = run(&paused, &Change::Resume(who()));
            proptest::prop_assert_eq!(wg(&resumed), &text);
        }
        // Its whole life: what it is told reads back each time, and nobody else's line moves.
        let edit = DeviceEdit {
            address: Some("10.86.12.99".parse().unwrap()),
            site_lan: Some(vec!["192.168.9.0/24".parse().unwrap()]),
            ends: Some(Some(ctx().now.wall + 9)),
            ..Default::default()
        };
        let link = |key| Change::Replace { id: device.id.clone(), key };
        let mut life = raw.clone();
        for what in [
            edit_of(&device.id, edit),
            link(KeyOrLink::Link),
            Change::CancelLink(device.id.clone()),
            Change::NewLink(device.id.clone()),
            Change::UseLink { code: ctx().secret, key: key(90).try_into().unwrap() },
            Change::Pause(who()),
            link(KeyOrLink::Key(key(91).try_into().unwrap())),
            Change::Resume(who()),
        ] {
            life = run(&life, &what);
        }
        for other in devices.iter().filter(|d| d.id != device.id) {
            let key = render::device_key(other).unwrap().public.to_string();
            let line = |t: &str| t.lines().find(|l| l.contains(&key)).map(str::to_owned);
            proptest::prop_assert_eq!(line(wg(&life)), line(&text));
        }

        // Every block gets lines and loses some, in one go.
        let all = run(&raw, &moved("10.87.0.0/16"));
        proptest::prop_assert_eq!(state(&all).0.networks[0].devices.len(), keys);

        let removed = run(&raw, &Change::Remove(who()));
        let (gone, new) = changed(&text, wg(&removed));
        proptest::prop_assert!(new.iter().all(String::is_empty), "{:?}", new);
        for line in gone.iter().filter(|l| !l.is_empty()) {
            let theirs = ["group", "old", "a word", "one more", "PublicKey = x", "# [Peer]"];
            proptest::prop_assert!(!theirs.iter().any(|t| line.contains(t)), "lost: {}\n{}", line, text);
        }
    }
}

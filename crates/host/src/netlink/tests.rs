use wgrest_core::code::Code;
use wgrest_core::model::IfName;
use wgrest_core::wire::{Kind, Step};

use super::*;

/// A nest with a port and nothing else, as the kernel of each byte order takes it.
#[test]
fn golden_bytes_in_the_machines_byte_order() {
    let mut m = Msg::new(0x1c, ACK, &[1, 1, 0, 0]);
    m.nest(8, |m| m.attr(6, &51820u16.to_ne_bytes()));
    #[cfg(target_endian = "little")]
    let want: &[u8] = &[
        32, 0, 0, 0, 0x1c, 0, 5, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 12, 0, 8, 0x80, 6, 0, 6, 0,
        0x6c, 0xca, 0, 0,
    ];
    #[cfg(target_endian = "big")]
    let want: &[u8] = &[
        0, 0, 0, 32, 0, 0x1c, 0, 5, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 12, 0x80, 8, 0, 6, 0, 6,
        0xca, 0x6c, 0, 0,
    ];
    assert_eq!(m.finish().unwrap(), want);
}

#[test]
fn attributes_are_read_back_and_a_broken_length_ends_the_list() {
    let mut m = Msg::new(1, 0, &[]);
    m.attr(3, b"abc");
    m.attr(4, &[]);
    let bytes = m.finish().unwrap();
    let body = &bytes[16..];
    assert_eq!(
        attrs(body).collect::<Vec<_>>(),
        [(3, b"abc".as_slice()), (4, b"".as_slice())]
    );
    assert_eq!(attrs(&body[..6]).count(), 0);
    assert_eq!(attrs(&[200, 0, 1, 0]).count(), 0);
}

#[test]
fn a_nest_too_long_for_its_length_is_an_error() {
    let mut m = Msg::new(1, 0, &[]);
    m.nest(8, |m| {
        for _ in 0..2 {
            m.attr(1, &[0; 40_000]);
        }
    });
    assert!(m.finish().is_err());
}

/// A message with nothing but its type.
fn bare(kind: u16) -> Vec<u8> {
    Msg::new(kind, 0, &[]).finish().unwrap()
}

#[test]
fn a_deletion_is_told_from_a_change() {
    use super::events::datagram;
    for (family, kind, event) in [
        (ROUTE, 16, Event::Changed),
        (ROUTE, 17, Event::Deleted),
        (ROUTE, 25, Event::Deleted),
        (ROUTE, 33, Event::Deleted),
        // nft's table: new, then deleted.
        (12, 0x0a00, Event::Changed),
        (12, 0x0a02, Event::Deleted),
    ] {
        assert_eq!(datagram(family, &bare(kind)), event, "{kind}");
    }
    let both = [bare(16), bare(21)].concat();
    assert_eq!(datagram(ROUTE, &both), Event::Deleted);
}

#[test]
fn a_datagram_ends_at_the_acknowledgement_an_error_is_an_error() {
    let mut replies = Vec::new();
    let mut data = Msg::new(16, 0, &[1, 2, 3, 4]).finish().unwrap();
    assert!(!split(&data, &mut replies).unwrap());
    data.extend(Msg::new(2, 0, &0i32.to_ne_bytes()).finish().unwrap());
    replies.clear();
    assert!(split(&data, &mut replies).unwrap());
    assert_eq!(replies, [[1, 2, 3, 4]]);
    let error = Msg::new(2, 0, &(-1i32).to_ne_bytes()).finish().unwrap();
    assert_eq!(
        split(&error, &mut replies).unwrap_err().raw_os_error(),
        Some(1)
    );
    assert!(split(&Msg::new(3, 0, &[]).finish().unwrap(), &mut replies).unwrap());
    // A dump that failed half way says so where it ends: what came before is not all.
    let failed = Msg::new(3, 0, &(-12i32).to_ne_bytes()).finish().unwrap();
    assert_eq!(
        split(&failed, &mut replies).unwrap_err().raw_os_error(),
        Some(12)
    );
    // A length that cannot be.
    assert!(split(&[1, 0, 0, 0, 0, 0, 0, 0], &mut replies).is_err());
}

/// Every raw call against a kernel, and the events they make.
#[test]
#[ignore = "needs a kernel of its own; engine.sh runs it"]
fn kernel_calls() {
    use std::net::IpAddr;
    use std::process::Command;
    use std::time::Duration;

    use wgrest_core::tunnel::{Family, IpNet, PlanRoute, Rule, Target};

    let range = |text: &str| -> IpNet { text.parse().unwrap() };
    let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
    let events = events().unwrap();
    let saw = |event: Event| {
        while let Ok(got) = events.recv_timeout(Duration::from_secs(2)) {
            if got == event {
                return;
            }
        }
        panic!("no {event:?}");
    };
    let net: IfName = "wgcalls".parse().unwrap();
    link_add(&net).unwrap();
    link_add(&net).unwrap();
    saw(Event::Changed);
    link_set(&net, 1400, true).unwrap();

    for address in ["10.77.0.1/24", "fd77::1/64"] {
        addr_add(&net, range(address), true).unwrap();
        addr_add(&net, range(address), true).unwrap();
    }
    let mut addresses = addr_list(&net).unwrap();
    addresses.sort();
    assert_eq!(addresses, [range("10.77.0.1/24"), range("fd77::1/64")]);

    let through = |dest: &str, table, target| PlanRoute {
        table,
        dest: range(dest),
        target,
        metric: None,
        src: None,
    };
    let device = || Target::Device("wgcalls".to_owned());
    let routes = [
        through("192.168.77.0/24", 254, device()),
        through("0.0.0.0/0", 7101, device()),
        through("fd88::/64", 7101, device()),
        through("::/0", 7101, Target::Unreachable),
    ];
    for route in &routes {
        route_add(route).unwrap();
        route_add(route).unwrap();
    }
    let ours = || {
        let mut ours: Vec<(u32, String, String)> = route_list()
            .unwrap()
            .into_iter()
            .filter(|r| r.protocol == 119)
            .map(|r| (r.table, r.dest.to_string(), r.device))
            .collect();
        ours.sort();
        ours
    };
    assert_eq!(ours().len(), 4, "{:?}", ours());
    assert!(ours().contains(&(254, "192.168.77.0/24".to_owned(), "wgcalls".to_owned())));

    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let rule = |family, from: &str| Rule {
        family,
        pref: 26010,
        iif: Some("wgcalls".to_owned()),
        oif: None,
        from: Some(range(from)),
        to: None,
        table: 7101,
        suppress_prefix: None,
    };
    let mut wide = rule(Family::V4, "10.77.0.0/24");
    wide.pref = 26000;
    wide.to = Some(ip("9.9.9.9"));
    wide.from = None;
    wide.table = 254;
    wide.suppress_prefix = Some(0);
    let rules = [
        wide,
        rule(Family::V4, "10.77.0.2/32"),
        rule(Family::V6, "fd77::2/128"),
    ];
    for rule in &rules {
        rule_add(rule).unwrap();
        rule_add(rule).unwrap();
    }
    let mut listed = rule_list().unwrap();
    listed.sort_by_key(|r| (r.pref, r.family == Family::V6));
    assert_eq!(listed, rules);

    let way = route_get(ip("1.1.1.1"), ip("10.77.0.2"), &net).unwrap();
    assert_eq!((way.table, way.device.as_str()), (7101, "wgcalls"));
    // The source is the server's own: the kernel will not look.
    assert!(route_get(ip("1.1.1.1"), ip("10.77.0.1"), &net).is_err());
    assert!(route_get(ip("1.1.1.1"), ip("fd77::2"), &net).is_err());

    for rule in &rules {
        rule_del(rule).unwrap();
        rule_del(rule).unwrap();
    }
    saw(Event::Deleted);
    assert_eq!(rule_list().unwrap(), []);
    for route in &routes {
        route_del(route).unwrap();
        route_del(route).unwrap();
    }
    assert_eq!(ours(), []);
    addr_del(&net, range("fd77::1/64")).unwrap();
    addr_del(&net, range("fd77::1/64")).unwrap();
    assert_eq!(addr_list(&net).unwrap(), [range("10.77.0.1/24")]);

    while events.recv_timeout(Duration::from_millis(300)).is_ok() {}
    link_del(&net).unwrap();
    link_del(&net).unwrap();
    saw(Event::Deleted);
    // A route through an interface that is gone is gone with it.
    route_del(&routes[1]).unwrap();
    assert!(route_add(&routes[1]).is_err());
    assert!(addr_list(&net).is_err());

    // A table of nft that somebody deletes is told at once.
    let nft = |args: &[&str]| assert!(Command::new("nft").args(args).status().unwrap().success());
    nft(&["add", "table", "inet", "watched"]);
    while events.recv_timeout(Duration::from_millis(300)).is_ok() {}
    nft(&["delete", "table", "inet", "watched"]);
    saw(Event::Deleted);
}

#[test]
fn a_refusal_of_the_kernel_says_what_to_do_about_it() {
    let net: IfName = "wg0".parse().unwrap();
    for (step, errno, code, kind) in [
        (
            Step::Devices,
            libc::EADDRINUSE,
            Code::PortTaken,
            Kind::Refused,
        ),
        (
            Step::Link,
            libc::EOPNOTSUPP,
            Code::ModuleMissing,
            Kind::NotReady,
        ),
        (
            Step::Devices,
            libc::EOPNOTSUPP,
            Code::NameInUse,
            Kind::Refused,
        ),
        (Step::Devices, libc::EINVAL, Code::NotApplied, Kind::Refused),
        // The machine's trouble, not the content's: saved and tried again.
        (
            Step::Devices,
            libc::ENODEV,
            Code::NotApplied,
            Kind::NotReady,
        ),
        (
            Step::Devices,
            libc::ENOMEM,
            Code::NotApplied,
            Kind::NotReady,
        ),
        (
            Step::Routes,
            libc::ENOBUFS,
            Code::NotApplied,
            Kind::NotReady,
        ),
    ] {
        let fault = fault(step, &net, &std::io::Error::from_raw_os_error(errno));
        assert_eq!((fault.code, fault.kind), (code, kind), "{errno}");
        assert_eq!(fault.values.len(), 1);
    }
}

/// The fuzzer's way in takes anything.
#[test]
fn every_reader_takes_what_is_cut_or_strange() {
    for data in [&[][..], &[0; 3], &[16; 64], &[255; 64], &bare(24)] {
        fuzz(data);
    }
}

#[test]
fn a_dump_that_a_change_cut_is_asked_again_a_few_times() {
    use std::io::{Error, ErrorKind};
    let cut = || Error::from(ErrorKind::Interrupted);
    let mut asked = 0;
    let third = again(|| {
        asked += 1;
        if asked < 3 {
            Err(cut())
        } else {
            Ok(asked)
        }
    });
    assert_eq!(third.unwrap(), 3);
    // Not for ever, and then it is the machine's trouble.
    asked = 0;
    let error = again(|| {
        asked += 1;
        Err::<(), _>(cut())
    })
    .unwrap_err();
    assert_eq!(asked, 5);
    assert_eq!(
        fault(Step::Devices, &"wg0".parse().unwrap(), &error).kind,
        Kind::NotReady
    );
    // Any other error is the answer.
    asked = 0;
    let refused = again(|| {
        asked += 1;
        Err::<(), _>(Error::from_raw_os_error(libc::EINVAL))
    });
    assert!(refused.is_err());
    assert_eq!(asked, 1);
}

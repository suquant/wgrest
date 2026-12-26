use super::*;

/// A message as bytes, from its parts in the machine's byte order.
fn message(kind: u16, flags: u16, fixed: &[u8], attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = fixed.to_vec();
    for (kind, data) in attributes {
        body.extend_from_slice(&(4 + data.len() as u16).to_ne_bytes());
        body.extend_from_slice(&kind.to_ne_bytes());
        body.extend_from_slice(data);
        body.resize(body.len().next_multiple_of(4), 0);
    }
    let mut out = (16 + body.len() as u32).to_ne_bytes().to_vec();
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(1 | flags).to_ne_bytes());
    out.extend_from_slice(&1u32.to_ne_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend(body);
    out
}

fn route(dest: &str, target: Target) -> PlanRoute {
    PlanRoute {
        table: 7101,
        dest: dest.parse().unwrap(),
        target,
        metric: Some(5),
        src: None,
    }
}

#[test]
fn golden_bytes_of_a_route_and_its_reading() {
    let mut route = route("192.168.7.9/24", Target::Device("wg0".to_owned()));
    route.src = Some("10.0.0.1".parse().unwrap());
    let bytes = route_msg(NEWROUTE, ACK | CREATE_REPLACE, &route, Some(9))
        .finish()
        .unwrap();
    let want = message(
        24,
        4 | 0x500,
        &[2, 24, 0, 0, 0, 119, 253, 1, 0, 0, 0, 0],
        &[
            (15, &7101u32.to_ne_bytes()),
            (1, &[192, 168, 7, 0]),
            (4, &9u32.to_ne_bytes()),
            (6, &5u32.to_ne_bytes()),
            (7, &[10, 0, 0, 1]),
        ],
    );
    assert_eq!(bytes, want);
    let fact = route_of(&bytes[16..], &|n| format!("if{n}")).unwrap();
    assert_eq!(fact.dest.to_string(), "192.168.7.0/24");
    assert_eq!((fact.device.as_str(), fact.table), ("if9", 7101));
    assert_eq!((fact.protocol, fact.metric), (119, 5));
}

#[test]
fn an_unreachable_default_has_no_interface_and_a_delete_takes_any_scope() {
    let route = route("::/0", Target::Unreachable);
    let bytes = route_msg(DELROUTE, ACK, &route, None).finish().unwrap();
    let want = message(
        25,
        4,
        &[10, 0, 0, 0, 0, 119, 255, 7, 0, 0, 0, 0],
        &[(15, &7101u32.to_ne_bytes()), (6, &5u32.to_ne_bytes())],
    );
    assert_eq!(bytes, want);
    let fact = route_of(&bytes[16..], &|n| n.to_string()).unwrap();
    assert_eq!(
        (fact.dest.to_string().as_str(), fact.device.as_str()),
        ("::/0", "")
    );
}

#[test]
fn a_route_over_two_lines_is_read_as_one_for_each() {
    let hop = |index: u32, gateway: [u8; 4]| {
        let mut hop = 16u16.to_ne_bytes().to_vec();
        hop.extend([0, 0]);
        hop.extend(index.to_ne_bytes());
        hop.extend(8u16.to_ne_bytes());
        hop.extend(5u16.to_ne_bytes());
        hop.extend(gateway);
        hop
    };
    let hops = [hop(2, [192, 168, 1, 1]), hop(3, [10, 200, 2, 2])].concat();
    let read = |hops: &[u8]| {
        let head = [2, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
        let bytes = message(24, 0, &head, &[(6, &100u32.to_ne_bytes()), (9, hops)]);
        routes_of(&bytes[16..], &|n| format!("if{n}"))
    };
    let routes = read(&hops);
    let seen = routes.iter().map(|r| (r.device.as_str(), r.gateway));
    assert!(seen.eq([
        ("if2", "192.168.1.1".parse().ok()),
        ("if3", "10.200.2.2".parse().ok()),
    ]));
    assert!(routes
        .iter()
        .all(|r| r.dest.to_string() == "0.0.0.0/0" && (r.table, r.metric) == (254, 100)));
    // A length that is too small or too large ends the list.
    assert_eq!(read(&[4, 0, 0, 0, 1, 0, 0, 0]).len(), 0);
    assert_eq!(read(&hops[..20]).len(), 1);
}

#[test]
fn golden_bytes_of_a_rule_and_its_reading() {
    let rule = Rule {
        family: Family::V4,
        pref: 26010,
        iif: Some("wg0".to_owned()),
        oif: None,
        from: Some("10.86.12.3/32".parse().unwrap()),
        to: Some("9.9.9.9".parse().unwrap()),
        table: 7101,
        suppress_prefix: Some(0),
    };
    let bytes = rule_msg(NEWRULE, ACK | CREATE_EXCL, &rule)
        .finish()
        .unwrap();
    let want = message(
        32,
        4 | 0x600,
        &[2, 32, 32, 0, 0, 0, 0, 1, 0, 0, 0, 0],
        &[
            (6, &26010u32.to_ne_bytes()),
            (15, &7101u32.to_ne_bytes()),
            (21, &[119]),
            (3, b"wg0\0"),
            (2, &[10, 86, 12, 3]),
            (1, &[9, 9, 9, 9]),
            (14, &0u32.to_ne_bytes()),
        ],
    );
    assert_eq!(bytes, want);
    assert_eq!(rule_of(&bytes[16..]), Some(rule.clone()));
    // Table 0: the kernel's action for a black hole.
    let shut = Rule { table: 0, ..rule };
    let bytes = rule_msg(NEWRULE, ACK, &shut).finish().unwrap();
    assert_eq!(bytes[16 + 7], 6);
    assert_eq!(rule_of(&bytes[16..]), Some(shut));
}

#[test]
fn a_rule_without_our_number_is_not_listed() {
    let theirs = message(32, 0, &[2, 0, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0], &[]);
    assert_eq!(rule_of(&theirs[16..]), None);
}

#[test]
fn what_is_cut_or_strange_is_read_as_nothing() {
    for body in [
        &[][..],
        &[2],
        &[2, 40, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0],
        &[7; 40],
    ] {
        fuzz(body);
        assert_eq!(rule_of(body), None);
    }
}

use super::*;

#[test]
fn keys_have_one_spelling() {
    let key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(200));
    let text = base64_key(&key);
    assert_eq!(text.len(), 44);
    assert_eq!(parse_base64_key(&text), Ok(key));
    assert_eq!(base64_key(&[0; 32]), format!("{}=", "A".repeat(43)));
    assert_eq!(base64_key(&[0xff; 32]), format!("{}8=", "/".repeat(42)));
    for bad in [
        "",
        "=",
        &text[..43],
        &format!("{text}="),
        &format!("{}B=", "A".repeat(42)),
    ] {
        assert_eq!(parse_base64_key(bad), Err(Code::KeyInvalid), "{bad}");
    }
}

#[test]
fn keys_of_low_order_are_refused() {
    let mut p_minus_1 = [0xff; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;
    let mut p = p_minus_1;
    p[0] = 0xed;
    let mut p_plus_1 = p_minus_1;
    p_plus_1[0] = 0xee;
    let mut one = [0; 32];
    one[0] = 1;
    let eight = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    let mut high_bit = eight;
    high_bit[31] |= 0x80;
    for bad in [[0; 32], one, p_minus_1, p, p_plus_1, eight, high_bit] {
        assert_eq!(PublicKey::new(bad), Err(Code::KeyInvalid), "{bad:02x?}");
    }
    let good = SecretKey::new([7; 32]).public().unwrap();
    assert_eq!(PublicKey::new(*good.bytes()), Ok(good));
}

/// What the list stands for: the shared value of a multiplication is zero.
fn gives_nothing_away(bytes: [u8; 32]) -> bool {
    let probe = x25519_dalek::StaticSecret::from([1u8; 32]);
    let shared = probe.diffie_hellman(&x25519_dalek::PublicKey::from(bytes));
    shared.was_contributory()
}

#[test]
fn the_list_refuses_what_a_multiplication_would() {
    // Every point of low order, and every number that has a second spelling below 2^255.
    let listed = LOW_ORDER.into_iter();
    let above_p = (0..19).map(|u| near_p(0xed + u));
    let small = (0..19).map(|u| std::array::from_fn(|i| if i == 0 { u } else { 0 }));
    for mut bytes in listed.chain(above_p).chain(small) {
        for high in [0, 0x80] {
            bytes[31] = bytes[31] & 0x7f | high;
            assert_eq!(
                PublicKey::new(bytes).is_ok(),
                gives_nothing_away(bytes),
                "{bytes:02x?}"
            );
        }
    }
    for listed in LOW_ORDER {
        assert!(!gives_nothing_away(listed), "{listed:02x?}");
    }
}

proptest::proptest! {
    #[test]
    fn the_list_agrees_on_any_key(bytes: [u8; 32]) {
        proptest::prop_assert_eq!(PublicKey::new(bytes).is_ok(), gives_nothing_away(bytes));
    }
}

#[test]
fn a_secret_key_does_not_print() {
    let text = format!("{:?}", Op::Key(SecretKey::new([7; 32])));
    assert_eq!(text, "Key(<hidden>)");
    assert_ne!(SecretKey::new([7; 32]), SecretKey::new([8; 32]));
}

#[test]
fn ranges() {
    let net: IpNet = "10.86.12.1/24".parse().unwrap();
    assert_eq!(net.to_string(), "10.86.12.1/24");
    assert_eq!(net.network().to_string(), "10.86.12.0/24");
    assert!(net.contains("10.86.12.200".parse().unwrap()));
    assert!(!net.contains("10.86.13.1".parse().unwrap()));
    assert!(!net.contains("::1".parse().unwrap()));
    let all: IpNet = "0.0.0.0/0".parse().unwrap();
    assert!(all.overlaps(&net) && net.overlaps(&all));
    assert!(!net.overlaps(&"10.86.13.0/24".parse().unwrap()));
    let six: IpNet = "fd4c:91e2:77a0::3/128".parse().unwrap();
    assert!(six.overlaps(&"fd4c:91e2:77a0::/64".parse().unwrap()));
    for bad in [
        "10.0.0.1",
        "10.0.0.1/33",
        "::/129",
        "10.0.0.1/+8",
        "a/8",
        "10.0.0.1/",
    ] {
        assert!(bad.parse::<IpNet>().is_err(), "{bad}");
    }
    let json = "\"10.86.12.1/24\"";
    assert_eq!(serde_json::to_string(&net).unwrap(), json);
    assert_eq!(serde_json::from_str::<IpNet>(json).unwrap(), net);
}

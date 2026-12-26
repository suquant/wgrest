#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn an_address_has_32_places_and_the_vpn_keeps_its_own() {
    let places = Arc::new(Places::default());
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    let held: Vec<_> = (0..32)
        .map(|_| places.take(ip("203.0.113.9"), false, true).unwrap())
        .collect();
    assert!(places.take(ip("203.0.113.9"), false, true).is_none());
    assert!(places.take(ip("::ffff:203.0.113.9"), false, true).is_none());
    drop(held);
    // One /64 is one address.
    let six: Vec<_> = (0..32)
        .map(|n| {
            places
                .take(ip(&format!("2001:db8::{n:x}")), false, true)
                .unwrap()
        })
        .collect();
    assert!(places.take(ip("2001:db8::ffff"), false, true).is_none());
    assert!(places.take(ip("2001:db8:1::1"), false, true).is_some());
    drop(six);
    // 112 from outside, then only the VPN.
    let outside: Vec<_> = (0..112u32)
        .map(|n| {
            places
                .take(IpAddr::from(n.to_be_bytes()), false, true)
                .unwrap()
        })
        .collect();
    assert!(places.take(ip("198.51.100.1"), false, true).is_none());
    // One device does not take all that is kept for the VPN: an admin gets in beside it.
    let device = |n: u8| places.take(IpAddr::from([10, 86, 12, n]), true, true);
    let greedy: Vec<_> = (0..32).map_while(|_| device(2)).collect();
    assert_eq!(greedy.len(), 6, "a browser's worth");
    let admin: Vec<_> = (0..32).map_while(|_| device(3)).collect();
    assert_eq!(admin.len(), 6);
    let last: Vec<_> = (0..32).map_while(|_| device(4)).collect();
    assert_eq!(last.len(), 4, "128 in all");
    drop((outside, greedy, admin, last));
    // A proxy stands for everybody.
    let proxy: Vec<_> = (0..100)
        .map(|_| places.take(ip("127.0.0.1"), false, false).unwrap())
        .collect();
    assert_eq!(proxy.len(), 100);
}

//! Guessing two-step codes with the right password from many addresses.

use super::*;

#[test]
fn many_addresses_do_not_guess_codes_faster_than_one() {
    let (mut logins, state) = (Logins::default(), state());
    let now = at(6000);
    let wrong = ask("sam", PASSWORD, Some("000000"));
    let mut looked_at = 0;
    for n in 0..200 {
        let ip = format!("2001:db8:0:{n:x}::1");
        match code(enter(&mut logins, &state, &wrong, &ip, now)) {
            Code::CodeWrong => looked_at += 1,
            Code::SlowDown => {}
            other => panic!("{other}"),
        }
    }
    assert_eq!(looked_at, 5, "as for one address");
    // The right one says no more than a wrong one while it waits.
    let right = ask("sam", PASSWORD, Some(&totp(SECRET, now.wall / 30)));
    let refused = enter(&mut logins, &state, &right, "2001:db8:1::1", now).unwrap_err();
    assert_eq!(refused.code, Code::SlowDown);
    assert_eq!(refused.values.get("retry_in"), Some(&Value::Number(1)));
    // The admin gets in from the VPN and, after that, from any address he is known by; others
    // do not notice.
    assert!(enter(&mut logins, &state, &right, "10.86.12.2", now).is_ok());
    session(&mut logins, &state, "Rosa", "2001:db8:2::1", now);
    let later = at(6000 + 60);
    session(&mut logins, &state, "sam", "2001:db8:1::1", later);
    for n in 0..200 {
        let ip = format!("2001:db8:5:{n:x}::1");
        let _ = enter(&mut logins, &state, &wrong, &ip, later);
    }
    let next = at(6000 + 90);
    session(&mut logins, &state, "sam", "2001:db8:1::1", next);
}

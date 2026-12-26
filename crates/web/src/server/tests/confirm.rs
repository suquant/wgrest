//! `?confirm=now`: a script cannot confirm on a second connection.

use super::*;

#[test]
fn a_token_may_skip_the_clock_of_a_file_too() {
    let server = server();
    let seen = format!(r#"{{"seen":"{}"}}"#, "06".repeat(32));
    for (verb, body) in [
        ("adopt", r#"{"seen_commands":[]}"#.to_owned()),
        ("apply", seen.clone()),
        ("undo", seen),
    ] {
        let head = format!("POST /api/v1/files/wg0/{verb}?confirm=now");
        let json = "Content-Type: application/json";
        let said = server.ask(
            &head,
            &["Host: 127.0.0.1", "Origin: http://127.0.0.1", TOKEN, json],
            &body,
        );
        let got = server.asked.try_recv().expect(&said.2);
        let got = serde_json::to_value(&got.act).unwrap();
        assert_eq!(got[verb]["confirm_now"], true, "{got}");
    }
}

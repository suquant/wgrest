#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn a_web_that_does_not_read_is_ended() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let writer = Writer::new(&ours).unwrap();
    for id in 0..12 {
        let reply = Answer::Metrics("x".repeat(1 << 20));
        writer.send(&Reply { id, reply }, Vec::new());
    }
    // What was written is there, and then the end; without one this read gives up.
    let patience = Duration::from_secs(5);
    theirs.set_read_timeout(Some(patience)).unwrap();
    let mut got = Vec::new();
    theirs.read_to_end(&mut got).unwrap();
    assert!(got.len() < BACKLOG, "{}", got.len());
}

/// A connection whose lines somebody reads into a channel like the keeper's.
fn reading() -> (UnixStream, mpsc::Receiver<Event>) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let (sender, events) = mpsc::sync_channel(super::super::QUEUE);
    read(ours, From::Web(1), sender);
    let patience = Duration::from_millis(500);
    theirs.set_write_timeout(Some(patience)).unwrap();
    (theirs, events)
}

fn line(act: serde_json::Value) -> Vec<u8> {
    let via = serde_json::json!({"https": true, "connection": 1});
    let line = serde_json::json!({"id": 1, "via": via, "do": act});
    let mut line = serde_json::to_vec(&line).unwrap();
    line.push(b'\n');
    line
}

#[test]
fn a_web_that_floods_a_busy_keeper_fills_its_own_socket() {
    let (mut web, events) = reading();
    let code = "a".repeat(200_000);
    let line = line(serde_json::json!({"link_open": {"code": code}}));
    let mut taken = 0;
    while taken < 100 && web.write_all(&line).is_ok() {
        taken += 1;
    }
    assert!(taken < 10, "{taken} lines wait in memory");
    assert!(matches!(events.recv(), Ok(Event::Line(..))));
}

// Before anybody has logged in: a list of empty words takes eight times its line.
#[test]
fn only_a_backup_comes_in_a_long_line() {
    let text = "x".repeat(3 << 20);
    let (mut web, events) = reading();
    web.write_all(&line(serde_json::json!({"restore": {"file": text}})))
        .unwrap();
    assert!(matches!(events.recv(), Ok(Event::Line(..))));
    let words = vec![""; 1 << 20];
    let adopt = serde_json::json!({"adopt": {"file": "wg1", "seen_commands": words}});
    web.write_all(&line(adopt)).unwrap();
    assert!(matches!(events.recv(), Ok(Event::Gone(_))));
}

#[test]
fn an_answer_that_web_would_not_take_is_said_to_be_too_large() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let writer = Writer::new(&ours).unwrap();
    let reply = Answer::Metrics("x".repeat(MAX_LINE));
    writer.send(&Reply { id: 5, reply }, Vec::new());
    let mut line = String::new();
    BufReader::new(theirs).read_line(&mut line).unwrap();
    let reply: Reply = serde_json::from_str(&line).unwrap();
    assert_eq!(reply.id, 5);
    assert_eq!(reply.reply, Answer::Error(Code::TooLarge.into()));
}

#[test]
fn a_kernel_without_ipv6_still_has_the_page() {
    let inside: Vec<IpAddr> = vec!["10.9.0.1".parse().unwrap(), "fd00:9::1".parse().unwrap()];
    let at = |server: &Server, ipv6| -> Vec<String> {
        let all = addresses(server, &inside, ipv6);
        all.iter().map(SocketAddr::to_string).collect()
    };
    let mut server = Server {
        listen: "[::]:443".parse().unwrap(),
        ..Server::default()
    };
    assert_eq!(at(&server, true), ["[::]:443"]);
    assert_eq!(at(&server, false), ["0.0.0.0:443"]);
    server.reachable = Reachable::Vpn;
    let all = [
        "127.0.0.1:443",
        "[::1]:443",
        "10.9.0.1:443",
        "[fd00:9::1]:443",
    ];
    assert_eq!(at(&server, true), all);
    assert_eq!(at(&server, false), ["127.0.0.1:443", "10.9.0.1:443"]);
    // Plain HTTP stays on this machine, with IPv6 or without.
    server.reachable = Reachable::Anywhere;
    server.certificate = Certificate::Off("dash.example.net".parse().unwrap());
    assert_eq!(at(&server, true), ["127.0.0.1:443", "[::1]:443"]);
    assert_eq!(at(&server, false), ["127.0.0.1:443"]);
}

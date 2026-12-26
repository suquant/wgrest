use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::thread;

use wgrest_core::tunnel::{Obfuscation, Peer, PostQuantum};

use super::*;

fn net() -> IfName {
    "wg0".parse().unwrap()
}

fn public(n: u8) -> PublicKey {
    SecretKey::new([n; 32]).public().unwrap()
}

/// An engine that answers one request with `reply` and gives the request back.
fn scripted(tag: &str, reply: String) -> (TextSocket, thread::JoinHandle<String>) {
    let dir = std::env::temp_dir().join(format!("wgt-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wg0.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(path).unwrap();
    let got = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut request = String::new();
        let mut reader = BufReader::new(&stream);
        while !request.ends_with("\n\n") {
            assert_ne!(reader.read_line(&mut request).unwrap(), 0);
        }
        (&stream).write_all(reply.as_bytes()).unwrap();
        request
    });
    (TextSocket::new(dir), got)
}

#[test]
fn a_change_is_one_request_with_every_value() {
    let (engine, got) = scripted("set", "errno=0\n\n".to_owned());
    let device = Peer {
        key: public(1),
        shared: Some(SecretKey::new([0xab; 32])),
        allowed: vec![
            "10.0.0.2/32".parse().unwrap(),
            "fd00::2/128".parse().unwrap(),
        ],
        endpoint: Some("[2001:db8::1]:6000".parse().unwrap()),
        keepalive: 25,
    };
    let ops = [
        Op::Key(SecretKey::new([9; 32])),
        Op::Port(51820),
        Op::Policy(QuantumPolicy {
            obfuscation: Obfuscation::Required,
            post_quantum: PostQuantum::Require,
        }),
        Op::Drop(public(2)),
        Op::Put(device),
    ];
    engine.send(&net(), &ops).unwrap();
    let want = format!(
        "set=1\nprivate_key={}\nlisten_port=51820\nobfuscation=required\npq_psk=require\n\
         public_key={}\nremove=true\n\
         public_key={}\nreplace_allowed_ips=true\npreshared_key={}\n\
         endpoint=[2001:db8::1]:6000\npersistent_keepalive_interval=25\nport_rotation_interval=off\n\
         allowed_ip=10.0.0.2/32\nallowed_ip=fd00::2/128\n\n",
        "09".repeat(32),
        hex(public(2).bytes()).as_str(),
        hex(public(1).bytes()).as_str(),
        "ab".repeat(32),
    );
    assert_eq!(got.join().unwrap(), want);
}

#[test]
fn a_reply_is_read_and_what_is_not_known_is_skipped() {
    let reply = format!(
        "private_key={}\nlisten_port=51820\nmtu=1420\nobfuscation=auto\nnew_thing=a=b\n\
         public_key={}\nallowed_ip=10.0.0.2/32\nendpoint=192.0.2.1:5\n\
         persistent_keepalive_interval=25\nlast_handshake_time_sec=1700000000\n\
         last_handshake_time_nsec=5\nrx_bytes=7\ntx_bytes=8\nrotation_state=x\npq_state=on\n\
         public_key={}\nallowed_ip=10.0.0.3/32\npq_state=off\n\
         errno=0\n\n",
        "09".repeat(32),
        hex(public(1).bytes()).as_str(),
        "00".repeat(32),
    );
    let (engine, got) = scripted("get", reply);
    let seen = engine.read(&net()).unwrap().unwrap();
    assert_eq!(got.join().unwrap(), "get=1\n\n");
    assert_eq!(seen.key, SecretKey::new([9; 32]).public().unwrap());
    assert_eq!(seen.port, 51820);
    assert_eq!(
        seen.policy,
        Some(QuantumPolicy {
            obfuscation: Obfuscation::Auto,
            post_quantum: PostQuantum::Off,
        })
    );
    // The key of low order is no device, and its range goes to nobody.
    assert_eq!(seen.peers.len(), 1);
    let one = &seen.peers[0];
    assert_eq!(one.peer.allowed.len(), 1);
    assert_eq!(one.peer.key, public(1));
    assert_eq!(one.peer.endpoint, Some("192.0.2.1:5".parse().unwrap()));
    assert_eq!(one.peer.keepalive, 25);
    assert_eq!((one.handshake, one.rx, one.tx), (Some(1_700_000_000), 7, 8));
    assert_eq!(one.quantum, Some(true));
}

#[test]
fn only_the_word_on_is_a_post_quantum_session() {
    for (line, quantum) in [
        ("", None),
        ("pq_state=off\n", Some(false)),
        ("pq_state=pending\n", Some(false)),
        ("pq_state=unsupported\n", Some(false)),
        ("pq_state=failed\n", Some(false)),
        ("pq_state=on\n", Some(true)),
    ] {
        let reply = format!(
            "private_key={}\npublic_key={}\n{line}errno=0\n\n",
            "09".repeat(32),
            hex(public(1).bytes()).as_str(),
        );
        let (engine, _) = scripted("quantum", reply);
        let seen = engine.read(&net()).unwrap().unwrap();
        assert_eq!(seen.peers[0].quantum, quantum, "{line}");
    }
}

#[test]
fn an_engine_without_a_key_is_nothing_and_so_is_no_socket() {
    let (engine, got) = scripted("empty", "mtu=1420\nerrno=0\n\n".to_owned());
    assert_eq!(engine.read(&net()), Ok(None));
    got.join().unwrap();
    // The listener is gone, its file is not. A program that another test starts at this moment holds
    // a copy of it until it runs.
    let gone = |_| {
        thread::sleep(Duration::from_millis(10));
        engine.read(&net()) == Ok(None)
    };
    assert!((0..200).any(gone));
    assert_eq!(engine.read(&"wg9".parse().unwrap()), Ok(None));
    let fault = engine.send(&net(), &[Op::Port(1)]).unwrap_err();
    assert_eq!(
        (fault.code, fault.kind),
        (Code::EngineStopped, Kind::NotReady)
    );
}

#[test]
fn an_error_number_is_a_refusal_and_a_cut_reply_is_not_an_answer() {
    for (tag, reply, code) in [
        ("e22", "errno=22\n\n", Code::NotApplied),
        ("e98", "errno=98\n\n", Code::PortTaken),
        ("cut", "listen_port=1\n", Code::EngineStopped),
    ] {
        let (engine, got) = scripted(tag, reply.to_owned());
        let fault = engine.send(&net(), &[Op::Port(1)]).unwrap_err();
        assert_eq!(fault.code, code, "{tag}");
        got.join().unwrap();
    }
}

// It never ends its reply and never lets a read time out, so the thread of the first request
// lives on: a second one beside it at every run would add up without end.
#[test]
fn no_second_request_is_started_beside_one_that_was_given_up() {
    let dir = std::env::temp_dir().join(format!("wgt-{}-drip", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wg0.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                while (&stream).write_all(b"a=b\n").is_ok() {
                    thread::sleep(std::time::Duration::from_millis(500));
                }
            });
        }
    });
    let engine = TextSocket::new(dir);
    engine.read(&net()).unwrap_err();
    let started = std::time::Instant::now();
    let fault = engine.read(&net()).unwrap_err();
    assert_eq!(fault.code, Code::EngineStopped);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

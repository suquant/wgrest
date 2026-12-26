//! One DNS question through an exit: the only thing that says whether an exit works.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};

use wgrest_core::tunnel::Now;
use wgrest_core::wire::{ExitTarget, Probe};

use crate::sys;

/// How long an answer may take.
const PATIENCE: Duration = Duration::from_secs(3);
/// When the same question is sent again: one packet may be lost on a full line, and an exit may
/// drop some while a device begins many connections.
const AGAIN: Duration = Duration::from_secs(1);

/// The question for the name servers of the root, which every resolver can answer.
fn question(id: [u8; 2]) -> [u8; 17] {
    let [a, b] = id;
    // Recursion wanted, one question: the empty name, type NS, class IN.
    [a, b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]
}

/// Whether this is the answer to our question: the same number, a reply, and no failure.
fn answers(id: [u8; 2], reply: &[u8]) -> bool {
    matches!(reply, [a, b, flags, code, ..]
        if [*a, *b] == id && flags & 0x80 != 0 && matches!(code & 0x0f, 0 | 3))
        && reply.len() >= 12
}

/// How long `server` took to answer, asked through `interface` if one is given.
pub(crate) fn ask(
    server: SocketAddr,
    interface: Option<&str>,
    patience: Duration,
) -> Option<Duration> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    if let Some(interface) = interface {
        sys::bind_to_device(&socket, interface).ok()?;
    }
    // Connected, so that only the server's packets arrive.
    socket.connect(server).ok()?;
    let took = wait_for(&socket, patience);
    // An answer that comes later still finds the socket. For a closed one the kernel sends an
    // error back, from the exit's address and by the uplink.
    std::thread::spawn(move || {
        std::thread::sleep(PATIENCE);
        drop(socket);
    });
    took
}

/// Sends the question, again each second, until it is answered or `patience` is over.
fn wait_for(socket: &UdpSocket, patience: Duration) -> Option<Duration> {
    let mut id = [0; 2];
    SystemRandom::new().fill(&mut id).ok()?;
    let start = Instant::now();
    let mut next = Duration::ZERO;
    let mut reply = [0; 512];
    loop {
        let left = patience.checked_sub(start.elapsed())?;
        if start.elapsed() >= next {
            socket.send(&question(id)).ok()?;
            next += AGAIN;
        }
        let wait = left.min(next.saturating_sub(start.elapsed()));
        socket
            .set_read_timeout(Some(wait.max(Duration::from_millis(1))))
            .ok()?;
        match socket.recv(&mut reply) {
            Ok(got) if answers(id, reply.get(..got)?) => return Some(start.elapsed()),
            Err(e) if !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return None;
            }
            _ => {}
        }
    }
}

/// Asks the exit's resolver.
pub fn exit(target: &ExitTarget, now: Now) -> Probe {
    let server = SocketAddr::from((target.resolver, 53));
    Probe {
        at: now.wall,
        took: ask(server, Some(target.interface.as_str()), PATIENCE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver(reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> SocketAddr {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 512];
            let (got, from) = server.recv_from(&mut buffer).unwrap();
            server.send_to(&reply(&buffer[..got]), from).unwrap();
        });
        address
    }

    fn reply_to(question: &[u8], code: u8) -> Vec<u8> {
        let mut reply = question.to_vec();
        reply[2] |= 0x80;
        reply[3] = code;
        reply
    }

    #[test]
    fn a_question_that_was_lost_on_the_way_is_asked_again() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 512];
            server.recv_from(&mut buffer).unwrap();
            let (got, from) = server.recv_from(&mut buffer).unwrap();
            server.send_to(&reply_to(&buffer[..got], 0), from).unwrap();
        });
        assert!(ask(address, None, PATIENCE).is_some());
    }

    #[test]
    fn a_late_answer_still_finds_the_socket() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let asker = std::thread::spawn(move || ask(address, None, Duration::from_millis(300)));
        let mut buffer = [0; 512];
        let (got, from) = server.recv_from(&mut buffer).unwrap();
        assert!(asker.join().unwrap().is_none());
        // A closed port would be said by an error: by the uplink, with the exit's address.
        server.connect(from).unwrap();
        for _ in 0..2 {
            server.send(&reply_to(&buffer[..got], 0)).unwrap();
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn an_answer_is_timed_and_anything_else_is_silence() {
        let patience = Duration::from_millis(300);
        let asked = |code| {
            let server = resolver(move |q| reply_to(q, code));
            ask(server, None, patience)
        };
        assert!(asked(0).is_some());
        assert!(asked(3).is_some(), "no such name is an answer");
        assert!(asked(2).is_none(), "a failing resolver does not answer");
        // Another number, and our own question sent back.
        let other = resolver(|q| {
            let mut reply = reply_to(q, 0);
            reply[0] ^= 1;
            reply
        });
        assert!(ask(other, None, patience).is_none());
        let echo = resolver(<[u8]>::to_vec);
        assert!(ask(echo, None, patience).is_none());
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(ask(silent.local_addr().unwrap(), None, patience).is_none());
    }
}

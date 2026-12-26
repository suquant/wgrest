//! The two looks that the check takes by hand: who holds a port, and whether a packet of a size
//! comes back.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::sys;

/// The program that holds a UDP port, as far as `/proc` tells.
pub(super) fn port_owner(port: u16) -> Option<String> {
    let wanted = format!(":{port:04X}");
    let inode = ["/proc/net/udp", "/proc/net/udp6"]
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .find_map(|table| {
            table.lines().skip(1).find_map(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                words
                    .get(1)?
                    .ends_with(&wanted)
                    .then(|| words.get(9).map(|w| (*w).to_owned()))?
            })
        })?;
    let socket = format!("socket:[{inode}]");
    let holds = |process: &Path| {
        std::fs::read_dir(process.join("fd"))
            .into_iter()
            .flatten()
            .flatten()
            .any(|fd| std::fs::read_link(fd.path()).is_ok_and(|t| t.as_os_str() == socket.as_str()))
    };
    let name = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .find(|p| holds(&p.path()))
        .and_then(|p| std::fs::read_to_string(p.path().join("comm")).ok());
    Some(name.map_or_else(String::new, |n| n.trim().to_owned()))
}

/// Whether a ping of `size` bytes in all, never fragmented, is answered.
pub(super) fn ping(
    to: Ipv4Addr,
    interface: Option<&str>,
    size: u16,
    patience: Duration,
) -> Option<bool> {
    let socket: UdpSocket = sys::ping_socket(false).ok()?;
    if let Some(interface) = interface {
        sys::bind_to_device(&socket, interface).ok()?;
    }
    // An echo request: type, code, checksum, identifier, sequence, then filling.
    let mut packet = vec![0u8; usize::from(size).checked_sub(20)?];
    let identifier = std::process::id().to_be_bytes();
    let head = [8, 0, 0, 0, identifier[2], identifier[3], 0, 1];
    for (slot, byte) in packet.iter_mut().zip(head) {
        *slot = byte;
    }
    let sum = checksum(&packet).to_be_bytes();
    for (slot, byte) in packet.iter_mut().skip(2).zip(sum) {
        *slot = byte;
    }
    // A packet that the interface cannot take whole is refused at once.
    if socket.send_to(&packet, SocketAddr::from((to, 0))).is_err() {
        return Some(false);
    }
    let start = Instant::now();
    let mut reply = vec![0u8; 2048];
    loop {
        let Some(left) = patience.checked_sub(start.elapsed()) else {
            return Some(false);
        };
        let left = left.max(Duration::from_millis(1));
        socket.set_read_timeout(Some(left)).ok()?;
        let Ok((got, from)) = socket.recv_from(&mut reply) else {
            return Some(false);
        };
        // Behind the IP header: an echo reply with our identifier.
        let header = usize::from(reply.first().map_or(0, |b| b & 0x0f)) * 4;
        let echo = reply.get(header..got).unwrap_or_default();
        if from.ip() == IpAddr::V4(to)
            && echo.first() == Some(&0)
            && echo.get(4..6) == head.get(4..6)
            && echo.len() + 20 == usize::from(size)
        {
            return Some(true);
        }
    }
}

/// The checksum of ICMP: the complement of the one's complement sum of the 16-bit words.
pub(super) fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|c| {
            let high = c.first().copied().unwrap_or(0);
            let low = c.get(1).copied().unwrap_or(0);
            u32::from(u16::from_be_bytes([high, low]))
        })
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The largest size between `low`, which passes, and `high`, which does not.
pub(super) fn largest(mut low: u16, mut high: u16, passes: impl Fn(u16) -> bool) -> u16 {
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if passes(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    low
}

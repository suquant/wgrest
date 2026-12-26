//! What the kernel says on its own: changes of links, addresses, routes, rules and nft.

use std::io;
use std::sync::mpsc;

use wgrest_core::wire::{Fault, Step};

use super::{refusal, NETFILTER};

/// What an event says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Something was added or changed.
    Changed,
    /// Something was deleted: if it was ours it has to be back at once.
    Deleted,
    /// The kernel dropped events: anything may have happened.
    Lost,
}

/// The subsystem of nft in the upper half of a message's type.
const NFTABLES: u16 = 10;

/// What a message of this type says; `family` is that of its socket.
pub(super) fn of(family: i32, message: &[u8]) -> Event {
    let kind = super::array(message, 4).map_or(0, u16::from_ne_bytes);
    let deleted = if family == NETFILTER {
        // A table, chain, rule, set, element, object or flowtable.
        kind >> 8 == NFTABLES && matches!(kind & 0xff, 2 | 5 | 8 | 11 | 14 | 20 | 23)
    } else {
        // A link, address, route or rule.
        matches!(kind, 17 | 21 | 25 | 33)
    };
    if deleted {
        Event::Deleted
    } else {
        Event::Changed
    }
}

/// What the messages of one datagram say together: a deletion is not hidden by what is around
/// it. A message that was cut to the buffer still has its type.
pub(super) fn datagram(family: i32, mut rest: &[u8]) -> Event {
    while let Some(length) = super::array(rest, 0).map(u32::from_ne_bytes) {
        if of(family, rest) == Event::Deleted {
            return Event::Deleted;
        }
        let length = (length as usize).max(16).next_multiple_of(4);
        rest = rest.get(length..).unwrap_or_default();
    }
    Event::Changed
}

/// One event for each change of a link, address, route, rule or nft table. The threads that
/// read go on as long as somebody takes what they send.
#[cfg(target_os = "linux")]
pub fn events() -> Result<mpsc::Receiver<Event>, Fault> {
    // Full, a reader waits, the kernel's buffer runs over and that is said as `Lost`.
    let (sender, receiver) = mpsc::sync_channel(64);
    // RTMGRP_LINK, IPV4_IFADDR, IPV4_ROUTE, IPV4_RULE, IPV6_IFADDR, IPV6_ROUTE and the group of
    // IPv6 rules; then the group of nft.
    for (family, groups) in [
        (
            super::ROUTE,
            0x1 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x40000,
        ),
        (NETFILTER, 0x40),
    ] {
        let socket = listen(family, groups).map_err(|e| refusal(Step::Link, None, &e))?;
        let sender = sender.clone();
        std::thread::spawn(move || read(family, &socket, &sender));
    }
    Ok(receiver)
}

/// Netlink is Linux's.
#[cfg(not(target_os = "linux"))]
pub fn events() -> Result<mpsc::Receiver<Event>, Fault> {
    Err(refusal(
        Step::Link,
        None,
        &io::ErrorKind::Unsupported.into(),
    ))
}

#[cfg(target_os = "linux")]
fn listen(family: i32, groups: u32) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    // SAFETY: socket takes plain numbers.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            family,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new and nobody else has it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: all zeros is a valid sockaddr_nl.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address.nl_groups = groups;
    let size = std::mem::size_of_val(&address) as libc::socklen_t;
    // SAFETY: the pointer and size describe `address`, which lives through the call.
    let bound = unsafe { libc::bind(fd.as_raw_fd(), std::ptr::from_ref(&address).cast(), size) };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(target_os = "linux")]
fn read(family: i32, socket: &std::os::fd::OwnedFd, sender: &mpsc::SyncSender<Event>) {
    use std::os::fd::AsRawFd;

    let mut buffer = vec![0u8; 8192];
    loop {
        // SAFETY: the pointer and length are those of `buffer`.
        let got = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };
        let event = match usize::try_from(got) {
            Ok(got) if got > 0 => datagram(family, buffer.get(..got).unwrap_or_default()),
            Ok(_) => return,
            Err(_) => match io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOBUFS) => Event::Lost,
                _ => return,
            },
        };
        if sender.send(event).is_err() {
            return;
        }
    }
}

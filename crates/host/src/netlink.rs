//! Netlink by hand, about ten messages: the message and its attributes, one request with its
//! answers, and the calls on interfaces. Addresses, routes and rules are in `route`, what the
//! kernel says on its own in `events`. Numbers in messages are in the machine's byte order.

use std::io;

use zeroize::{Zeroize, Zeroizing};

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::model::IfName;
use wgrest_core::wire::{Fault, Kind, Step};

mod events;
mod route;

pub use events::{events, Event};
pub use route::{
    addr_add, addr_del, addr_list, route_add, route_del, route_get, route_list, rule_add, rule_del,
    rule_list,
};

/// The routing family.
pub(crate) const ROUTE: i32 = 0;
/// The netfilter family, where nftables is.
pub(crate) const NETFILTER: i32 = 12;
/// The generic family, where WireGuard is.
pub(crate) const GENERIC: i32 = 16;

const REQUEST: u16 = 1;
pub(crate) const ACK: u16 = 4;
pub(crate) const DUMP: u16 = 0x300;
const CREATE_EXCL: u16 = 0x600;
const NESTED: u16 = 0x8000;
const HEADER: usize = 16;

const NEWLINK: u16 = 16;
const DELLINK: u16 = 17;
const GETLINK: u16 = 18;

/// Linux's numbers of the address families, the same on every machine it runs on.
pub(crate) const INET: u8 = 2;
pub(crate) const INET6: u8 = 10;

/// One request being built. It may hold a private key, so it is wiped after it is sent.
pub(crate) struct Msg {
    bytes: Vec<u8>,
    too_long: bool,
}

impl Msg {
    /// The header, then the part of fixed size.
    pub(crate) fn new(kind: u16, flags: u16, fixed: &[u8]) -> Self {
        let mut bytes = vec![0; HEADER];
        for (slot, byte) in bytes.iter_mut().skip(4).zip(
            kind.to_ne_bytes()
                .into_iter()
                .chain((REQUEST | flags).to_ne_bytes())
                .chain(1u32.to_ne_bytes()),
        ) {
            *slot = byte;
        }
        bytes.extend_from_slice(fixed);
        let mut msg = Self {
            bytes,
            too_long: false,
        };
        msg.pad();
        msg
    }

    fn pad(&mut self) {
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
    }

    fn write(&mut self, at: usize, data: &[u8]) {
        for (slot, byte) in self.bytes.iter_mut().skip(at).zip(data) {
            *slot = *byte;
        }
    }

    /// Adds one attribute.
    pub(crate) fn attr(&mut self, kind: u16, data: &[u8]) {
        let length = u16::try_from(4 + data.len()).unwrap_or_else(|_| {
            self.too_long = true;
            0
        });
        self.bytes.extend_from_slice(&length.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(data);
        self.pad();
    }

    /// Adds an attribute that holds the attributes `inside` adds.
    pub(crate) fn nest(&mut self, kind: u16, inside: impl FnOnce(&mut Self)) {
        let at = self.bytes.len();
        self.attr(kind | NESTED, &[]);
        inside(self);
        match u16::try_from(self.bytes.len() - at) {
            Ok(length) => self.write(at, &length.to_ne_bytes()),
            Err(_) => self.too_long = true,
        }
    }

    /// A message that was finished before.
    pub(crate) fn built(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            too_long: false,
        }
    }

    /// The bytes to send.
    pub(crate) fn finish(mut self) -> io::Result<Vec<u8>> {
        match u32::try_from(self.bytes.len()) {
            Ok(length) if !self.too_long => {
                self.write(0, &length.to_ne_bytes());
                Ok(self.bytes)
            }
            _ => {
                self.bytes.zeroize();
                Err(io::ErrorKind::InvalidInput.into())
            }
        }
    }
}

/// The attributes in `bytes`, as kind and value; a length that cannot be ends them.
pub(crate) fn attrs(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(u16::from_ne_bytes(array(bytes, 0)?));
        let kind = u16::from_ne_bytes(array(bytes, 2)?) & 0x3fff;
        let data = bytes.get(4..length)?;
        bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, data))
    })
}

/// `N` bytes from `at`, if there are that many.
pub(crate) fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

/// Asks again for a dump that a change cut, a few times. No other error carries no number and
/// is `Interrupted`.
fn again<T>(mut ask: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..4 {
        match ask() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted && e.raw_os_error().is_none() => {}
            answer => return answer,
        }
    }
    ask()
}

/// The number of the nftables rules of this network namespace.
pub(crate) fn nft_generation() -> io::Result<u32> {
    // NFT_MSG_GETGEN of nftables; the family and the rest before the attributes say nothing.
    let answer = talk(NETFILTER, Msg::new(10 << 8 | 16, ACK, &[0; 4]))?;
    let id = answer
        .first()
        .and_then(|m| attrs(m.get(4..)?).find(|a| a.0 == 1))
        .and_then(|(_, data)| array(data, 0));
    id.map(u32::from_be_bytes)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Sends one request and returns what came back before the acknowledgement or the end of the
/// dump, each without its header.
#[cfg(target_os = "linux")]
pub(crate) fn talk(family: i32, msg: Msg) -> io::Result<Vec<Vec<u8>>> {
    let request = Zeroizing::new(msg.finish()?);
    again(|| once(family, &request))
}

#[cfg(target_os = "linux")]
fn once(family: i32, request: &[u8]) -> io::Result<Vec<Vec<u8>>> {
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
    // SAFETY: the pointer and length are those of `request`. An unconnected netlink socket
    // sends to the kernel.
    let sent = unsafe { libc::send(fd.as_raw_fd(), request.as_ptr().cast(), request.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    // Each datagram is wiped where it lay. To wipe the whole buffer at every request, byte by
    // byte, costs more than the request: a change of many devices makes thousands.
    let mut buffer = vec![0u8; 64 * 1024];
    // A device's dump holds its private key: what is given up is wiped.
    let mut replies = Zeroizing::new(Vec::new());
    loop {
        // SAFETY: the pointer and length are those of `buffer`.
        let got = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        let got = usize::try_from(got).map_err(|_| io::Error::last_os_error())?;
        // With MSG_TRUNC a message that did not fit says its true length, and is refused here.
        let done = match buffer.get(..got) {
            Some(datagram) => split(datagram, &mut replies),
            None => Err(io::ErrorKind::InvalidData.into()),
        };
        let got = got.min(buffer.len());
        if let Some(datagram) = buffer.get_mut(..got) {
            datagram.zeroize();
        }
        if done? {
            return Ok(std::mem::take(&mut *replies));
        }
    }
}

/// Netlink is Linux's.
#[cfg(not(target_os = "linux"))]
pub(crate) fn talk(_family: i32, msg: Msg) -> io::Result<Vec<Vec<u8>>> {
    msg.finish()?.zeroize();
    Err(io::ErrorKind::Unsupported.into())
}

/// Takes the messages of one datagram. True at the acknowledgement or the end of a dump.
fn split(mut rest: &[u8], replies: &mut Vec<Vec<u8>>) -> io::Result<bool> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    while !rest.is_empty() {
        let length = u32::from_ne_bytes(array(rest, 0).ok_or_else(bad)?) as usize;
        let kind = u16::from_ne_bytes(array(rest, 4).ok_or_else(bad)?);
        let flags = u16::from_ne_bytes(array(rest, 6).ok_or_else(bad)?);
        let body = rest
            .get(HEADER..length)
            .filter(|_| length >= HEADER)
            .ok_or_else(bad)?;
        // The dump was cut by a change and what was read cannot be trusted.
        if flags & 0x10 != 0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match kind {
            // An error, or the acknowledgement as error 0.
            2 => {
                return match i32::from_ne_bytes(array(body, 0).ok_or_else(bad)?) {
                    0 => Ok(true),
                    error => Err(io::Error::from_raw_os_error(error.saturating_neg())),
                }
            }
            // The end of a dump carries the error that cut it short, if one did.
            3 => {
                return match array(body, 0).map_or(0, i32::from_ne_bytes) {
                    0 => Ok(true),
                    error => Err(io::Error::from_raw_os_error(error.saturating_neg())),
                }
            }
            _ => replies.push(body.to_vec()),
        }
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(false)
}

/// What the kernel's refusal means at this step: put back, or saved and tried again.
pub(crate) fn fault(step: Step, net: &IfName, error: &io::Error) -> Fault {
    refusal(step, Some(net.clone()), error)
}

/// The same for what may belong to no network.
fn refusal(step: Step, net: Option<IfName>, error: &io::Error) -> Fault {
    let (code, kind) = match error.raw_os_error() {
        Some(libc::EADDRINUSE) => (Code::PortTaken, Kind::Refused),
        Some(libc::EOPNOTSUPP) if step == Step::Link => (Code::ModuleMissing, Kind::NotReady),
        // There is an interface of this name that is not WireGuard.
        Some(libc::EOPNOTSUPP) => (Code::NameInUse, Kind::Refused),
        // The machine's trouble, not the content's: saved and tried again.
        Some(libc::ENODEV | libc::ENOMEM | libc::ENOBUFS) => (Code::NotApplied, Kind::NotReady),
        // A dump that changes kept cutting.
        _ if error.kind() == io::ErrorKind::Interrupted => (Code::NotApplied, Kind::NotReady),
        _ => (Code::NotApplied, Kind::Refused),
    };
    let mut values = Values::new();
    if let Some(number) = error.raw_os_error() {
        values.insert(
            "errno".to_owned(),
            Value::Number(number.unsigned_abs().into()),
        );
    }
    Fault {
        step,
        network: net,
        code,
        values,
        kind,
    }
}

fn name(msg: &mut Msg, net: &IfName) {
    // IFLA_IFNAME, with its end.
    msg.attr(3, &[net.as_str().as_bytes(), &[0]].concat());
}

/// The fixed part of a link message: its number, the flags and which of them change.
fn link_header(index: u32, flags: u32) -> [u8; 16] {
    let mut header = [0; 16];
    let fields = [index, flags, flags];
    for (slot, byte) in header
        .iter_mut()
        .skip(4)
        .zip(fields.into_iter().flat_map(u32::to_ne_bytes))
    {
        *slot = byte;
    }
    header
}

fn link_index(net: &str) -> io::Result<u32> {
    let mut msg = Msg::new(GETLINK, ACK, &[0; 16]);
    // IFLA_IFNAME, with its end.
    msg.attr(3, &[net.as_bytes(), &[0]].concat());
    let replies = talk(ROUTE, msg)?;
    let index = replies.first().and_then(|r| array(r, 4));
    Ok(u32::from_ne_bytes(index.ok_or(io::ErrorKind::InvalidData)?))
}

fn done(result: io::Result<Vec<Vec<u8>>>, step: Step, net: &IfName) -> Result<(), Fault> {
    match result {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(e) => Err(fault(step, net, &e)),
    }
}

/// Makes a WireGuard interface; one of this name that is there already is left as it is.
pub fn link_add(net: &IfName) -> Result<(), Fault> {
    let mut msg = Msg::new(NEWLINK, ACK | CREATE_EXCL, &[0; 16]);
    name(&mut msg, net);
    msg.nest(18, |m| m.attr(1, b"wireguard"));
    done(talk(ROUTE, msg), Step::Link, net)
}

/// Deletes an interface; one that is not there is fine.
pub fn link_del(net: &IfName) -> Result<(), Fault> {
    let mut msg = Msg::new(DELLINK, ACK, &[0; 16]);
    name(&mut msg, net);
    match talk(ROUTE, msg) {
        Err(e) if e.raw_os_error() == Some(libc::ENODEV) => Ok(()),
        result => done(result, Step::Link, net),
    }
}

/// Sets MTU and up or down.
pub fn link_set(net: &IfName, mtu: u32, up: bool) -> Result<(), Fault> {
    let set = || {
        // IFF_UP is bit 0; it is both the value and, to take it down, the change.
        let mut header = link_header(link_index(net.as_str())?, u32::from(up));
        for (slot, byte) in header.iter_mut().skip(12).zip(1u32.to_ne_bytes()) {
            *slot = byte;
        }
        let mut msg = Msg::new(NEWLINK, ACK, &header);
        msg.attr(4, &mtu.to_ne_bytes());
        talk(ROUTE, msg)
    };
    done(set(), Step::Address, net)
}

/// For the fuzzer: everything that reads what the kernel sends.
#[doc(hidden)]
pub fn fuzz(data: &[u8]) {
    let mut replies = Vec::new();
    let _ = split(data, &mut replies);
    replies.push(data.to_vec());
    for reply in replies {
        route::fuzz(&reply);
        let _ = events::datagram(0, &reply);
    }
    crate::kernel::fuzz(data);
}

#[cfg(test)]
mod tests;

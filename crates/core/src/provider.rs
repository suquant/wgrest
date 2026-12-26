//! A provider's WireGuard file, read into what an exit needs. Commands are never kept; they are
//! named, so that the page can say what was left out. A line that would change how the tunnel
//! works and is not understood refuses the whole file: half a file is not an exit.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::code::{Code, Value, Values};
use crate::model::{HostName, ProviderFile, ProviderPeer, Refusal};
use crate::tunnel::{parse_base64_key, IpNet, PublicKey, SecretKey};

/// The largest file that is read.
const LIMIT: usize = 256 * 1024;
/// The most servers in one file.
const PEERS: usize = 64;

/// The commands of `wg-quick`.
const COMMANDS: [&str; 4] = ["PreUp", "PostUp", "PreDown", "PostDown"];

fn refuse(line: u32) -> Refusal {
    let mut values = Values::new();
    values.insert("line".to_owned(), Value::Number(line.into()));
    Refusal {
        code: Code::ExitFileInvalid,
        field: Some("file"),
        values,
    }
}

#[derive(Default)]
struct Interface {
    key: Option<SecretKey>,
    addresses: Vec<IpNet>,
    dns: Option<Ipv4Addr>,
    mtu: Option<u16>,
    left_out: Vec<String>,
}

#[derive(Default)]
struct Peer {
    public: Option<PublicKey>,
    shared: Option<SecretKey>,
    endpoint: Option<String>,
    allowed: Vec<IpNet>,
    keepalive: u16,
}

enum Section {
    Before,
    Interface,
    Peer,
}

fn parts(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|p| !p.is_empty())
}

/// A range, or a bare address as a single one.
fn net(text: &str) -> Option<IpNet> {
    match text.parse::<IpAddr>() {
        Ok(a) => IpNet::new(a, if a.is_ipv4() { 32 } else { 128 }).ok(),
        Err(_) => text.parse().ok(),
    }
}

/// `host:port` or `[v6]:port`.
fn endpoint(text: &str) -> Option<&str> {
    let (host, port) = text.rsplit_once(':')?;
    if port.parse::<u16>().ok()? == 0 {
        return None;
    }
    let good = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(six) => six.parse::<Ipv6Addr>().is_ok(),
        None => host.parse::<HostName>().is_ok() && !host.contains(':'),
    };
    good.then_some(text)
}

fn interface_line(out: &mut Interface, key: &str, value: &str) -> Option<()> {
    if let Some(command) = COMMANDS.iter().find(|c| c.eq_ignore_ascii_case(key)) {
        if !out.left_out.iter().any(|l| l == command) {
            out.left_out.push((*command).to_owned());
        }
        return Some(());
    }
    match key.to_ascii_lowercase().as_str() {
        "privatekey" => out.key = Some(SecretKey::new(parse_base64_key(value).ok()?)),
        "address" => {
            for part in parts(value) {
                out.addresses.push(net(part)?);
            }
        }
        // Names are search domains, which a server's exit has no use for.
        "dns" => {
            out.dns = out.dns.or_else(|| {
                parts(value)
                    .filter_map(|p| p.parse::<Ipv4Addr>().ok())
                    .find(|a| !a.is_loopback() && !a.is_unspecified())
            });
        }
        "mtu" => out.mtu = Some(value.parse().ok().filter(|m| *m >= 576)?),
        // Ours to decide, so what the file says of them does not count.
        "listenport" | "table" | "fwmark" | "saveconfig" => {}
        _ => return None,
    }
    Some(())
}

fn peer_line(out: &mut Peer, key: &str, value: &str) -> Option<()> {
    match key.to_ascii_lowercase().as_str() {
        "publickey" => out.public = Some(PublicKey::new(parse_base64_key(value).ok()?).ok()?),
        "presharedkey" => out.shared = Some(SecretKey::new(parse_base64_key(value).ok()?)),
        "endpoint" => out.endpoint = Some(endpoint(value)?.to_owned()),
        "allowedips" => {
            for part in parts(value) {
                out.allowed.push(net(part)?);
            }
        }
        "persistentkeepalive" => {
            out.keepalive = if value.eq_ignore_ascii_case("off") {
                0
            } else {
                value.parse().ok()?
            };
        }
        _ => return None,
    }
    Some(())
}

/// Reads the file; its commands are left out and named.
pub fn read(text: &str) -> Result<ProviderFile, Refusal> {
    if text.len() > LIMIT {
        return Err(Code::TooLarge.into());
    }
    let mut interface = Interface::default();
    let mut peers: Vec<Peer> = Vec::new();
    let mut section = Section::Before;
    let mut interfaces = 0;
    for (number, raw) in (1u32..).zip(text.trim_start_matches('\u{feff}').lines()) {
        // As wg-quick does: a `#` ends the line, wherever it stands.
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[interface]") {
            interfaces += 1;
            if interfaces > 1 {
                return Err(refuse(number));
            }
            section = Section::Interface;
        } else if line.eq_ignore_ascii_case("[peer]") {
            if peers.len() == PEERS {
                return Err(refuse(number));
            }
            peers.push(Peer::default());
            section = Section::Peer;
        } else {
            let (key, value) = line.split_once('=').ok_or_else(|| refuse(number))?;
            let (key, value) = (key.trim(), value.trim());
            match section {
                Section::Before => None,
                Section::Interface => interface_line(&mut interface, key, value),
                Section::Peer => peers
                    .last_mut()
                    .and_then(|peer| peer_line(peer, key, value)),
            }
            .ok_or_else(|| refuse(number))?;
        }
    }
    // What is missing has no line of its own.
    let missing = || refuse(0);
    let mut out = Vec::new();
    for peer in peers {
        out.push(ProviderPeer {
            public: peer.public.ok_or_else(missing)?,
            shared: peer.shared,
            endpoint: peer.endpoint.ok_or_else(missing)?,
            allowed: peer.allowed,
            keepalive: peer.keepalive,
        });
    }
    let everything = |n: &IpNet| n.addr().is_ipv4() && n.prefix() == 0;
    if interface.addresses.is_empty() || !out.iter().any(|p| p.allowed.iter().any(everything)) {
        return Err(missing());
    }
    Ok(ProviderFile {
        key: interface.key.ok_or_else(missing)?,
        addresses: interface.addresses,
        dns: interface.dns,
        mtu: interface.mtu,
        peers: out,
        left_out: interface.left_out,
    })
}

#[cfg(test)]
mod tests;

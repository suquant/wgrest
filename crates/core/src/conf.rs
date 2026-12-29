//! The line editor of the WireGuard-style state files, and what their lines say.
//!
//! A file is kept line by line and only ever added to or changed by line, so an untouched part
//! is written back with the same bytes. A setting that is not ours and that wgrest does not
//! act on stays where it is.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use crate::code::Code;
use crate::model::{
    Access, BrokenFile, Bundle, BundleFile, Device, DeviceId, DeviceKey, HostFile, IfName, Network,
    Server, State,
};
use crate::netplan::ipv6_on;
use crate::tunnel::{IpNet, PublicKey};
use crate::wire::{ClientKind, DeviceFile, Facts, KEY_GAP};

pub(crate) mod doc;
pub(crate) mod ini;
pub(crate) mod read;
pub(crate) mod render;
mod time;

use doc::{Block, Doc, Kind};
use ini::Ini;
use read::{bad, Line};

pub use read::derived_id;

/// The MTU of the interface and of every device file behind an uplink of 1500.
pub const MTU: u16 = 1416;

/// One file, kept line by line.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Conf {
    ini: Ini,
}

/// Why a file cannot be read.
pub type ConfError = BrokenFile;

/// Reads one file.
pub fn parse(text: &str) -> Result<Conf, ConfError> {
    Ok(Conf {
        ini: Ini::new(text),
    })
}

impl std::fmt::Display for Conf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.ini.fmt(f)
    }
}

fn broken(file: String) -> impl FnOnce((u32, Code)) -> BrokenFile {
    move |(line, code)| BrokenFile { file, line, code }
}

/// Whether a network's file carries the line that makes it wgrest's.
pub fn ours(text: &str) -> bool {
    Ini::new(text)
        .blocks()
        .iter()
        .any(|b| b.kind == Kind::Interface && !b.off && b.own("adopted").is_some())
}

/// Whether a file that is not ours makes this server a client of another one, as a phone's own
/// file does: a peer with an address to call, and either no port to be called at or everything
/// sent through that peer. Such a file is no network of this server.
pub fn client(text: &str) -> bool {
    if ours(text) {
        return false;
    }
    let blocks = Ini::new(text).blocks();
    let live = |kind| blocks.iter().filter(move |b| b.kind == kind && !b.off);
    let port = live(Kind::Interface).any(|b| b.one("listenport").is_some());
    let everything = |b: &Block| b.wg("allowedips").any(|s| s.value.contains("/0"));
    live(Kind::Peer).any(|b| b.one("endpoint").is_some() && (!port || everything(b)))
}

/// The ports that a file asks for, also one that cannot be read as a network.
pub fn ports(text: &str) -> Vec<u16> {
    let blocks = Ini::new(text).blocks();
    let heads = blocks
        .iter()
        .filter(|b| b.kind == Kind::Interface && !b.off);
    heads
        .filter_map(|b| b.one("listenport")?.value.trim().parse().ok())
        .collect()
}

/// The one `[Interface]` of a WireGuard file and the blocks of its devices.
fn read_network(name: &IfName, ini: &Ini, blocks: &[Block]) -> Line<Network> {
    if let Some(line) = ini.stray() {
        return Err(bad(line));
    }
    let mut interfaces = blocks
        .iter()
        .filter(|b| b.kind == Kind::Interface && !b.off);
    let (Some(head), None) = (interfaces.next(), interfaces.next()) else {
        return Err(bad(0));
    };
    let peers: Vec<&Block> = blocks.iter().filter(|b| b.kind == Kind::Peer).collect();
    read::network(name, head, &peers)
}

/// The keys and ids that are taken, by servers and devices.
#[derive(Default)]
pub(crate) struct Used {
    keys: Vec<PublicKey>,
    ids: BTreeSet<DeviceId>,
}

impl Used {
    /// Takes those of a network; the line of the first block that has one that is taken, or an
    /// address of a device above it. Of two devices with one address only the last gets it, and
    /// its traffic would leave by the exit of the other.
    pub(crate) fn take(&mut self, net: &Network, lines: &[u32]) -> Result<(), u32> {
        self.keys.extend(net.key.public().ok());
        let mut addresses = BTreeSet::new();
        for (i, device) in net.devices.iter().enumerate() {
            let key = render::device_key(device).map(|k| k.public);
            let twice = !read::addresses(device).all(|a| addresses.insert(a));
            let id = !self.ids.insert(device.id.clone());
            if twice || id || key.is_some_and(|k| self.keys.contains(&k)) {
                return Err(lines.get(i).copied().unwrap_or_default());
            }
            self.keys.extend(key);
        }
        Ok(())
    }
}

/// Where the key of each `[Peer]` stands, for the line of a key that is used twice.
fn key_lines(blocks: &[Block]) -> Vec<u32> {
    blocks
        .iter()
        .filter(|b| b.kind == Kind::Peer)
        .map(|b| b.one("publickey").map_or(b.line, |s| s.line))
        .collect()
}

/// The state that a bundle's files say. A file that cannot be read adds nothing to the state.
pub fn state(bundle: &Bundle) -> (State, Vec<BrokenFile>) {
    let mut state = State::default();
    let mut broken_files = Vec::new();
    let mut used = Used::default();
    for (file, text) in &bundle.files {
        let text = text.expose();
        let ini = Ini::new(text);
        let result = match file {
            BundleFile::Settings => {
                let mut read = state.clone();
                read::settings(&ini.blocks(), &mut read).map(|()| state = read)
            }
            BundleFile::WireGuard(name) if ours(text) => {
                let blocks = ini.blocks();
                read_network(name, &ini, &blocks).and_then(|net| {
                    used.take(&net, &key_lines(&blocks)).map_err(bad)?;
                    state.networks.push(net);
                    Ok(())
                })
            }
            BundleFile::Exit(id) => {
                read::exit(*id, text, &ini.blocks()).map(|exit| state.exits.push(exit))
            }
            BundleFile::UciWgrest => {
                let mut read = state.clone();
                crate::uci::blocks(text)
                    .and_then(|blocks| read::settings(&blocks, &mut read))
                    .map(|()| state = read)
            }
            BundleFile::UciNetwork => crate::uci::blocks(text).map(|blocks| {
                for error in crate::uci::networks(&blocks, &mut used, &mut state.networks) {
                    broken_files.push(broken(file.to_string())(error));
                }
            }),
            BundleFile::WireGuard(_) | BundleFile::UciFirewall => Ok(()),
        };
        if let Err(error) = result {
            broken_files.push(broken(file.to_string())(error));
        }
    }
    (state, broken_files)
}

/// The bundle without the networks that cannot be read, and what is wrong with those. Nobody
/// has accepted them: they are found, as a file that somebody else wrote.
pub fn readable(mut bundle: Bundle) -> (Bundle, Vec<BrokenFile>) {
    let mut wrong = Vec::new();
    for broken in state(&bundle).1 {
        let network = |f: &BundleFile| matches!(f, BundleFile::WireGuard(_));
        let had = bundle.files.len();
        bundle
            .files
            .retain(|f, _| !network(f) || f.to_string() != broken.file);
        if bundle.files.len() < had {
            wrong.push(broken);
        }
    }
    (bundle, wrong)
}

/// Reads `host.conf`.
pub fn host(text: &str) -> Result<HostFile, ConfError> {
    read::host(text, &Ini::new(text).blocks()).map_err(broken("host.conf".to_owned()))
}

/// Reads a network's file, also one that is not ours yet.
pub fn network(name: &IfName, text: &str) -> Result<Network, ConfError> {
    let ini = Ini::new(text);
    let blocks = ini.blocks();
    read_network(name, &ini, &blocks)
        .and_then(|net| {
            Used::default()
                .take(&net, &key_lines(&blocks))
                .map_err(bad)?;
            Ok(net)
        })
        .map_err(broken(BundleFile::WireGuard(name.clone()).to_string()))
}

/// Whether a line is one of the commands that `wg-quick` runs as root.
pub(crate) fn command(line: &str) -> Option<&str> {
    let line = line.trim();
    let line = line.strip_prefix("#~").unwrap_or(line).trim();
    // `wg-quick` reads with bash, which drops NUL bytes, and runs the word itself where no `=`
    // comes behind it.
    let key = line.split(['=', '#']).next()?.replace('\0', "");
    let key = key.trim().to_ascii_lowercase();
    ["preup", "postup", "predown", "postdown"]
        .contains(&key.as_str())
        .then_some(line)
}

/// The commands of a file, which wgrest never runs.
pub fn commands(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(command)
        .filter(|l| l.split_once('=').is_some_and(|(_, v)| !v.trim().is_empty()))
        .map(str::to_owned)
        .collect()
}

/// The ranges that reach the local networks: the network's own, the sites, and the LANs on
/// the server's uplinks.
fn local(server: &Server, net: &Network, device: &Device, facts: &Facts) -> Vec<IpNet> {
    let mut all = vec![net.address4.network()];
    let six = net.address6.filter(|_| ipv6_on(server, facts));
    all.extend(six.map(|a| a.network()));
    let sites = net.devices.iter().filter(|d| d.id != device.id);
    all.extend(sites.flat_map(|d| d.site_lan.iter().copied()));
    let uplink = |name: &str| {
        let default = |r: &&crate::wire::RouteFact| r.table == 254 && r.dest.prefix() == 0;
        facts
            .routes
            .iter()
            .filter(default)
            .any(|r| r.device == name)
    };
    for link in facts.links.iter().filter(|l| uplink(&l.name)) {
        let lan = |a: &&IpNet| match a.addr() {
            std::net::IpAddr::V4(v4) => v4.is_private(),
            std::net::IpAddr::V6(v6) => v6.is_unique_local(),
        };
        all.extend(link.addresses.iter().filter(lan).map(|a| a.network()));
    }
    let mut seen = BTreeSet::new();
    all.retain(|n| seen.insert(n.to_string()));
    all
}

/// A device's own file, with [`KEY_GAP`] where its private key goes. None while the server's
/// address is not known or the device has none. An old shared key is shown as hidden: it never
/// leaves the server.
pub fn device_file(
    server: &Server,
    net: &Network,
    device: &Device,
    kind: ClientKind,
    facts: &Facts,
) -> Option<DeviceFile> {
    let host = server.address.as_ref()?.as_str();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let resolver = net.address4.addr();
    let allowed: Vec<String> = match &device.access {
        Access::Everything => vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
        Access::Lan => {
            let ranges = local(server, net, device, facts);
            ranges.iter().map(ToString::to_string).collect()
        }
        // The file names this resolver, so no name is found unless it is sent there too.
        Access::Custom(ranges) => {
            let missing = !ranges.iter().any(|r| r.contains(resolver));
            let all = ranges.iter().map(ToString::to_string);
            all.chain(missing.then(|| format!("{resolver}/32")))
                .collect()
        }
    };
    let mut address = format!("{}/32", device.address4?);
    if let Some(a) = device.address6.filter(|_| ipv6_on(server, facts)) {
        address.push_str(&format!(", {a}/128"));
    } else if allowed.iter().any(|range| range.contains(':')) {
        // An address that leads nowhere. Without one of its family some systems leave an IPv6
        // range out, and the phone's own IPv6 goes beside the VPN.
        let [a, b, c, d] = device.address4?.octets().map(u16::from);
        let held = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, a << 8 | b, c << 8 | d);
        address.push_str(&format!(", {held}/128"));
    }
    let own = match kind {
        ClientKind::Wireguard => format!("DNS = {resolver}\n"),
        // `fv` sets no resolver and refuses a file that names one.
        ClientKind::Fvpnq => "Obfuscation = required\nPostQuantum = require\n".to_owned(),
    };
    let shared = match render::device_key(device) {
        Some(DeviceKey {
            shared: Some(_), ..
        }) => "PresharedKey = <hidden>\n",
        _ => "",
    };
    let text = format!(
        "[Interface]\nPrivateKey = {KEY_GAP}\nAddress = {address}\n{own}MTU = {}\n\n\
         [Peer]\nPublicKey = {}\n{shared}AllowedIPs = {}\nEndpoint = {host}:{}\n\
         PersistentKeepalive = 25\n",
        crate::change::mtu(net, facts),
        net.key.public().ok()?,
        allowed.join(", "),
        net.port,
    );
    Some(DeviceFile {
        file: crate::model::Secret::new(text),
    })
}

#[cfg(test)]
pub(crate) mod tests;

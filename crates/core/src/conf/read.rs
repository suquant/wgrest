//! Blocks of either grammar to the model. A value that cannot be read names its line.

use std::collections::BTreeSet;
use std::net::IpAddr;

use super::doc::{Block, Kind, Setting};
use super::ini::{mark, retired};
use super::time;
use crate::code::Code;
use crate::model::{
    Access, Admin, AdminLogin, Admission, Certificate, Device, DeviceDns, DeviceId, DeviceKey,
    EngineKind, Exit, ExitId, HostFile, HostName, IfName, LanMode, Name, Network, OldAddress,
    OtherFirewalls, PasswordHash, Reachable, Server, ServerDns, Setup, StartedBy, State, Token,
    TokenKind, TwoStep, WhenDown,
};
use crate::tunnel::{parse_base64_key, IpNet, PublicKey, SecretKey};

/// What is wrong, at which line from 1; 0 is the file as a whole.
pub(crate) type Line<T> = Result<T, (u32, Code)>;

pub(crate) fn bad(line: u32) -> (u32, Code) {
    (line, Code::FileInvalid)
}

fn value<T: std::str::FromStr>(setting: &Setting) -> Line<T> {
    setting.value.parse().map_err(|_| bad(setting.line))
}

fn own<T: std::str::FromStr>(block: &Block, key: &str) -> Line<Option<T>> {
    block.own(key).map(value).transpose()
}

/// One of the words that a setting can be.
fn word<T: Copy>(block: &Block, key: &str, words: &[(&str, T)]) -> Line<Option<T>> {
    let Some(setting) = block.own(key) else {
        return Ok(None);
    };
    let found = words.iter().find(|(w, _)| *w == setting.value);
    found.map(|(_, v)| Some(*v)).ok_or(bad(setting.line))
}

/// UCI writes `1` and `0`.
const SWITCH: &[(&str, bool)] = &[
    ("on", true),
    ("yes", true),
    ("1", true),
    ("off", false),
    ("no", false),
    ("0", false),
];

fn switch(block: &Block, key: &str, default: bool) -> Line<bool> {
    Ok(word(block, key, SWITCH)?.unwrap_or(default))
}

fn time_of(block: &Block, key: &str) -> Line<Option<u64>> {
    block
        .own(key)
        .map(|s| time::read(&s.value).ok_or(bad(s.line)))
        .transpose()
}

fn net(text: &str) -> Result<IpNet, Code> {
    // wg takes a bare address as a single one.
    match text.parse::<IpAddr>() {
        Ok(a) => IpNet::new(a, if a.is_ipv4() { 32 } else { 128 }),
        Err(_) => text.parse(),
    }
}

fn list(text: &str, line: u32) -> Line<Vec<IpNet>> {
    text.split([',', ' '])
        .filter(|p| !p.is_empty())
        .map(|p| net(p).map_err(|_| bad(line)))
        .collect()
}

fn nets(block: &Block, key: &str) -> Line<Vec<IpNet>> {
    let mut all = Vec::new();
    for s in block.wg(key) {
        all.extend(list(&s.value, s.line)?);
    }
    Ok(all)
}

/// The id of a device whose block has none: from its public key.
pub fn derived_id(key: &PublicKey) -> Result<DeviceId, Code> {
    let digest = ring::digest::digest(&ring::digest::SHA256, key.bytes());
    id_of(digest.as_ref())
}

/// Eight characters of base32 from the first five bytes.
pub(crate) fn id_of(bytes: &[u8]) -> Result<DeviceId, Code> {
    const ABC: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bits = bytes
        .iter()
        .take(5)
        .fold(0u64, |n, b| n << 8 | u64::from(*b));
    (0..8)
        .map(|i| {
            let five = (bits >> (35 - 5 * i)) as usize & 31;
            ABC.get(five).map_or('a', |c| char::from(*c))
        })
        .collect::<String>()
        .parse()
}

fn key(setting: &Setting) -> Line<PublicKey> {
    PublicKey::try_from(setting.value.clone()).map_err(|_| bad(setting.line))
}

fn secret(setting: &Setting) -> Line<SecretKey> {
    let bytes = parse_base64_key(&setting.value).map_err(|_| bad(setting.line))?;
    Ok(SecretKey::new(bytes))
}

/// `<hash> until <time>`; `preset` stands for the hash of a password that the host set.
fn setup(setting: &Setting) -> Line<(Option<Setup>, u64)> {
    let at = setting.line;
    let (what, until) = setting.value.split_once(" until ").ok_or(bad(at))?;
    let until = time::read(until.trim()).ok_or(bad(at))?;
    let link = match what.trim() {
        "preset" => None,
        hash => Some(Setup {
            hash: hash.parse().map_err(|_| bad(at))?,
            until,
        }),
    };
    Ok((link, until))
}

fn access(block: &Block) -> Line<Access> {
    let Some(s) = block.own("access") else {
        return Ok(Access::Everything);
    };
    match s.value.split_once(' ').unwrap_or((&s.value, "")) {
        ("everything", "") => Ok(Access::Everything),
        ("lan", "") => Ok(Access::Lan),
        ("custom", ranges) => Ok(Access::Custom(list(ranges, s.line)?)),
        _ => Err(bad(s.line)),
    }
}

fn dns(block: &Block) -> Line<DeviceDns> {
    match block.own("dns") {
        None => Ok(DeviceDns::Auto),
        Some(s) if s.value == "auto" => Ok(DeviceDns::Auto),
        Some(s) if s.value == "server" => Ok(DeviceDns::Server),
        Some(s) => Ok(DeviceDns::Address(value(s)?)),
    }
}

fn admission(block: &Block) -> Line<Admission> {
    let key = match block.one("publickey") {
        None => None,
        Some(s) => Some(DeviceKey {
            public: key(s)?,
            shared: block.one("presharedkey").map(secret).transpose()?,
        }),
    };
    let since = time_of(block, "since")?.unwrap_or(0);
    let link = match block.own("setup") {
        Some(s) => setup(s)?.0,
        None => None,
    };
    Ok(match (block.own("state").map(|s| s.value.as_str()), key) {
        (Some("waiting"), _) => Admission::Waiting(link),
        (Some("ended"), Some(key)) => Admission::Ended { key, since },
        // A block that only wgrest can see is never admitted, whatever it says.
        (Some("paused"), Some(key)) => Admission::Paused { key, since },
        (None, Some(key)) if block.off => Admission::Paused { key, since },
        (None, Some(key)) => Admission::Active(key),
        _ => return Err(bad(block.line)),
    })
}

/// Every single address that is a device's, its first ones and any further.
pub(crate) fn addresses(device: &Device) -> impl Iterator<Item = IpAddr> + '_ {
    let more = device.site_lan.iter().filter(|n| {
        let whole = if n.addr().is_ipv4() { 32 } else { 128 };
        n.prefix() == whole
    });
    let own = [
        device.address4.map(IpAddr::V4),
        device.address6.map(IpAddr::V6),
    ];
    own.into_iter().flatten().chain(more.map(IpNet::addr))
}

pub(crate) fn device(block: &Block, ranges: (IpNet, Option<IpNet>)) -> Line<Device> {
    let at = block.line;
    let admission = admission(block)?;
    let public = match &admission {
        Admission::Active(k) => Some(k.public),
        Admission::Paused { key, .. } | Admission::Ended { key, .. } => Some(key.public),
        Admission::Waiting(_) => None,
    };
    let id: DeviceId = match (own(block, "id")?, public) {
        (Some(id), _) => id,
        (None, Some(key)) => derived_id(&key).map_err(|_| bad(at))?,
        (None, None) => return Err(bad(at)),
    };
    let note = || block.note.as_deref().and_then(|n| n.parse::<Name>().ok());
    let name = match own(block, "name")?.or_else(note) {
        Some(name) => name,
        None => id.as_str().parse().map_err(|_| bad(at))?,
    };
    let old_address = block
        .own("oldaddress")
        .map(|s| {
            let (address, since) = s.value.split_once(" since ").ok_or(bad(s.line))?;
            Ok(OldAddress {
                address: address.trim().to_owned(),
                since: time::read(since.trim()).ok_or(bad(s.line))?,
            })
        })
        .transpose()?;
    let mut device = Device {
        id,
        name,
        person: own(block, "person")?,
        note: own(block, "note")?,
        access: access(block)?,
        dns: dns(block)?,
        exit: own(block, "exit")?.unwrap_or_default(),
        ends: time_of(block, "ends")?,
        address4: None,
        address6: None,
        site_lan: Vec::new(),
        endpoint: block.one("endpoint").map(|s| s.value.clone()),
        keepalive: match block.one("persistentkeepalive") {
            Some(s) if s.value != "off" => value(s)?,
            _ => 0,
        },
        old_address,
        admission,
    };
    let mut seen = BTreeSet::new();
    let allowed = nets(block, "allowedips")?;
    for net in allowed.into_iter().filter(|n| seen.insert(*n)) {
        match net.addr() {
            IpAddr::V4(a)
                if net.prefix() == 32
                    && ranges.0.contains(net.addr())
                    && device.address4.is_none() =>
            {
                device.address4 = Some(a);
            }
            IpAddr::V6(a)
                if net.prefix() == 128
                    && ranges.1.is_some_and(|r| r.contains(net.addr()))
                    && device.address6.is_none() =>
            {
                device.address6 = Some(a);
            }
            _ => device.site_lan.push(net),
        }
    }
    Ok(device)
}

/// A network from its block and those of its devices.
pub(crate) fn network(name: &IfName, head: &Block, peers: &[&Block]) -> Line<Network> {
    let at = head.line;
    // `wg-quick` takes any case here, and then writes its own file over ours.
    let saves = |s: &&Setting| s.value.eq_ignore_ascii_case("true");
    if let Some(s) = head.wg("saveconfig").find(saves) {
        return Err((s.line, Code::SaveConfig));
    }
    let engine = word(
        head,
        "engine",
        &[
            ("wireguard", EngineKind::Wireguard),
            ("fvpnq", EngineKind::Fvpnq),
        ],
    )?;
    let lan = word(
        head,
        "lan",
        &[("nat", LanMode::Nat), ("routed", LanMode::Routed)],
    )?;
    let private = head.one("privatekey").ok_or(bad(at))?;
    let port = head.one("listenport").ok_or((0, Code::PortMissing))?;
    let address = nets(head, "address")?;
    let address4 = *address.iter().find(|a| a.addr().is_ipv4()).ok_or(bad(0))?;
    let address6 = address.iter().find(|a| a.addr().is_ipv6()).copied();
    // The kernel makes a route of it, and a wider one would take the server's own traffic.
    if address4.prefix() < 8 || address6.is_some_and(|a| a.prefix() < 16) {
        return Err(bad(head.one("address").map_or(at, |s| s.line)));
    }
    let devices = peers
        .iter()
        .map(|b| device(b, (address4, address6)))
        .collect::<Line<Vec<_>>>()?;
    Ok(Network {
        name: name.clone(),
        title: own(head, "title")?,
        key: secret(private)?,
        port: match value(port)? {
            0 => return Err(bad(port.line)),
            port => port,
        },
        address4,
        address6,
        mtu: head.one("mtu").map(value).transpose()?,
        engine: engine.unwrap_or_default(),
        lan: lan.unwrap_or_default(),
        stopped: switch(head, "stopped", false)?,
        adopted: match head.own("adopted").map(|s| s.value.as_str()) {
            Some("wg-quick") => StartedBy::WgQuick,
            _ => StartedBy::Nothing,
        },
        routes: head.one("table").is_none_or(|s| s.value == "auto"),
        devices,
    })
}

fn server(block: &Block, server: &mut Server) -> Line<()> {
    let name = |s: &Setting, n: &str| n.trim().parse::<HostName>().map_err(|_| bad(s.line));
    server.address = own(block, "address")?;
    if let Some(listen) = own(block, "listen")? {
        server.listen = listen;
    }
    let reachable = [("anywhere", Reachable::Anywhere), ("vpn", Reachable::Vpn)];
    if let Some(reachable) = word(block, "reachable", &reachable)? {
        server.reachable = reachable;
    }
    if let Some(s) = block.own("certificate") {
        server.certificate = match s.value.split_once(' ') {
            None if s.value == "own" => Certificate::Own,
            Some(("letsencrypt", n)) => Certificate::LetsEncrypt(name(s, n)?),
            Some(("off", n)) => Certificate::Off(name(s, n)?),
            _ => return Err(bad(s.line)),
        };
    }
    // A key of its own, so that a release without proxies reads the rest of the file. That one
    // also leaves it there when it gets a certificate, which then is the newer choice.
    let proxy = block.own("proxy");
    if let Some(s) = proxy.filter(|_| server.certificate == Certificate::Own) {
        server.certificate = Certificate::proxy(&s.value).map_err(|_| bad(s.line))?;
    }
    match block.own("dns") {
        None => {}
        Some(s) if s.value == "server" => server.dns = ServerDns::Server,
        Some(s) => server.dns = ServerDns::Address(value(s)?),
    }
    if let Some(exit) = own(block, "newdeviceexit")? {
        server.new_device_exit = exit;
    }
    let firewalls = [
        ("ask", OtherFirewalls::Ask),
        ("manage", OtherFirewalls::Manage),
    ];
    if let Some(other) = word(block, "otherfirewalls", &firewalls)? {
        server.other_firewalls = other;
    }
    server.ipv6 = switch(block, "ipv6", server.ipv6)?;
    server.hide_forestvpn = switch(block, "hideforestvpn", false)?;
    // Missing or any other value: off.
    server.forestvpn_apps = switch(block, "forestvpnapps", false).unwrap_or(false);
    server.security_notice = switch(block, "securitynotice", server.security_notice)?;
    server.web = switch(block, "web", server.web)?;
    if let Some(seq) = own(block, "engineseq")? {
        server.engine_seq = seq;
    }
    Ok(())
}

fn admin(block: &Block) -> Line<Admin> {
    let password: Option<PasswordHash> = own(block, "password")?;
    let two_step: Option<TwoStep> = own(block, "twostep")?;
    let link = block.own("setup").map(setup).transpose()?;
    let login = match (password, link) {
        (Some(password), Some((None, until))) => AdminLogin::Preset { password, until },
        (Some(password), link) => AdminLogin::Active {
            password,
            two_step,
            reset: link.and_then(|(link, _)| link),
        },
        (None, Some((Some(link), _))) => AdminLogin::Invited(link),
        // No admin without a way in.
        (None, _) => return Err(bad(block.line)),
    };
    Ok(Admin {
        name: own(block, "name")?.ok_or(bad(block.line))?,
        login,
    })
}

fn token(block: &Block) -> Line<Token> {
    let kinds = [("all", TokenKind::All), ("metrics", TokenKind::Metrics)];
    let need = bad(block.line);
    Ok(Token {
        name: own(block, "name")?.ok_or(need)?,
        kind: word(block, "kind", &kinds)?.ok_or(need)?,
        hash: own(block, "hash")?.ok_or(need)?,
        made: time_of(block, "made")?.ok_or(need)?,
    })
}

/// The `[Server]`, `[Admin]` and `[Token]` blocks.
pub(crate) fn settings(blocks: &[Block], state: &mut State) -> Line<()> {
    for block in blocks.iter().filter(|b| !b.off) {
        match block.kind {
            Kind::Server => server(block, &mut state.server)?,
            Kind::Admin => state.admins.push(admin(block)?),
            Kind::Token => state.tokens.push(token(block)?),
            _ => {}
        }
    }
    Ok(())
}

fn when_down(block: &Block) -> Line<WhenDown> {
    let words = [("block", WhenDown::Block), ("direct", WhenDown::Direct)];
    Ok(word(block, "whendown", &words)?.unwrap_or_default())
}

/// An exit's file. A provider's one is read by [`crate::provider`].
pub(crate) fn exit(id: ExitId, text: &str, blocks: &[Block]) -> Line<Exit> {
    let kind = match id {
        ExitId::ForestVpn => Kind::ForestVpn,
        ExitId::File(_) => Kind::Interface,
    };
    let block = blocks
        .iter()
        .find(|b| b.kind == kind && !b.off)
        .ok_or(bad(0))?;
    let when_down = when_down(block)?;
    Ok(match id {
        ExitId::ForestVpn => Exit::ForestVpn {
            location: own(block, "location")?.ok_or(bad(block.line))?,
            when_down,
        },
        ExitId::File(number) => Exit::File {
            number,
            name: own(block, "name")?.ok_or(bad(block.line))?,
            when_down,
            file: crate::provider::read(text).map_err(|refusal| (0, refusal.code))?,
        },
    })
}

/// The hosting company's file. What cannot be read turns exits and engines off, so anything
/// that could hide a setting is refused: a line that is no comment, one above `[Host]`, or a
/// second `[Host]`.
pub(crate) fn host(text: &str, blocks: &[Block]) -> Line<HostFile> {
    let mut inside = false;
    for (number, line) in (1u32..).zip(text.lines()) {
        let line = line.trim();
        let header = line == "[Host]";
        let comment = line.starts_with('#') && mark(line).is_empty() && !retired(line);
        let early = !inside && comment && line.contains('=');
        if !(line.is_empty() || header || comment) || early || (inside && header) {
            return Err(bad(number));
        }
        inside |= header;
    }
    let mut file = HostFile::default();
    for block in blocks {
        let text = |key: &str| block.own(key).map(|s| s.value.clone());
        file.name = text("name");
        file.logo = text("logo");
        file.support = text("support");
        file.firewall_help = text("firewallhelp");
        file.code = text("code");
        file.exits_and_engines_off = word(block, "exitsandengines", &[("off", true)])?.is_some();
        file.security_notice = word(block, "securitynotice", SWITCH)?;
    }
    Ok(file)
}

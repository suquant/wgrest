//! The same editor for UCI export text, on OpenWrt. Only our own sections are ever touched:
//! the interfaces and devices named `wgrest_*` in `network`, and the sections of
//! `/etc/config/wgrest`.

use std::ops::Range;

use crate::code::Code;
use crate::conf::doc::{Block, Doc, Field, Kind, Setting};
use crate::conf::read::{self, bad, Line};
use crate::conf::Used;
use crate::model::{BrokenFile, Bundle, DeviceId, Network, State};

mod text;

use text::{sections, Section};

/// One file, kept as its text.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Conf {
    uci: Uci,
}

/// Why a file cannot be read.
pub type ConfError = BrokenFile;

/// Reads one file.
pub fn parse(text: &str) -> Result<Conf, ConfError> {
    Uci::new_at(text)
        .map(|uci| Conf { uci })
        .map_err(|(line, code)| BrokenFile {
            file: String::new(),
            line,
            code,
        })
}

impl std::fmt::Display for Conf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.uci.fmt(f)
    }
}

/// The state that a bundle's files say.
pub fn state(bundle: &Bundle) -> (State, Vec<BrokenFile>) {
    crate::conf::state(bundle)
}

/// The switches, which UCI writes as `1` and `0`.
const SWITCHES: [&str; 6] = [
    "Stopped",
    "IPv6",
    "HideForestVPN",
    "ForestVPNApps",
    "SecurityNotice",
    "Web",
];

/// The option that a setting is kept in.
fn option(kind: Kind, field: &Field) -> (bool, String) {
    let word = match field.key {
        "PublicKey" => "public_key",
        "PrivateKey" => "private_key",
        "PresharedKey" => "preshared_key",
        "ListenPort" => "listen_port",
        "PersistentKeepalive" => "persistent_keepalive",
        "Address" if kind != Kind::Server => return (true, "addresses".to_owned()),
        "AllowedIPs" => return (true, "allowed_ips".to_owned()),
        "MTU" => "mtu",
        "Name" if kind == Kind::Peer => return (false, "description".to_owned()),
        "NewDeviceExit" => "new_device_exit",
        "OtherFirewalls" => "other_firewalls",
        "HideForestVPN" => "hide_forestvpn",
        "ForestVPNApps" => "forestvpn_apps",
        "SecurityNotice" => "security_notice",
        "EngineSeq" => "engine_seq",
        "OldAddress" => "old_address",
        "TwoStep" => "two_step",
        "WhenDown" => "when_down",
        other => other,
    };
    let word = word.to_ascii_lowercase();
    let name = if field.ours {
        format!("wgrest_{word}")
    } else {
        word
    };
    (false, name)
}

fn kind_of(section: &Section) -> Option<(Kind, String)> {
    let ours = |name: &str| name.starts_with("wgrest_");
    let wireguard = matches!(section.value("proto"), Some("wireguard" | "none"));
    Some(match section.kind.as_str() {
        "interface" if ours(&section.name) && wireguard => (Kind::Interface, section.name.clone()),
        "server" => (Kind::Server, String::new()),
        "admin" => (Kind::Admin, String::new()),
        "token" => (Kind::Token, String::new()),
        other => {
            let net = other.strip_prefix("wireguard_").filter(|n| ours(n))?;
            (Kind::Peer, net.to_owned())
        }
    })
}

/// Whether netifd leaves a section out: LuCI's switch, or ours.
fn disabled(section: &Section) -> bool {
    let on = ["1", "on", "true", "yes", "enabled"];
    section.value("disabled").is_some_and(|v| on.contains(&v))
}

fn block(at: usize, section: &Section) -> Option<Block> {
    let (kind, net) = kind_of(section)?;
    let mut block = Block {
        kind,
        off: kind == Kind::Peer && disabled(section),
        line: section.line,
        at,
        net,
        set: Vec::new(),
        ours: Vec::new(),
        note: None,
    };
    for option in &section.options {
        let [_, name, value] = option.words.as_slice() else {
            continue;
        };
        let (ours, key) = match name.strip_prefix("wgrest_") {
            Some(rest) => (true, rest),
            None if name == "description" => (true, "name"),
            None if name == "addresses" => (false, "address"),
            None => (false, name.as_str()),
        };
        let setting = Setting {
            key: key.replace('_', ""),
            value: value.trim().to_owned(),
            line: option.line,
        };
        if ours {
            block.ours.push(setting);
        } else {
            block.set.push(setting);
        }
    }
    if kind == Kind::Interface && disabled(section) {
        let stopped = Setting {
            key: "stopped".to_owned(),
            value: "1".to_owned(),
            line: section.line,
        };
        block.ours.insert(0, stopped);
    }
    // A device's section is named `wgrest_<id>`.
    let id = section.name.strip_prefix("wgrest_").unwrap_or_default();
    if kind == Kind::Peer && block.own("id").is_none() && id.parse::<DeviceId>().is_ok() {
        block.ours.push(Setting {
            key: "id".to_owned(),
            value: id.to_owned(),
            line: section.line,
        });
    }
    if let Some(host) = section.value("endpoint_host") {
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let port = section.value("endpoint_port").unwrap_or("51820");
        block.set.push(Setting {
            key: "endpoint".to_owned(),
            value: format!("{host}:{port}"),
            line: section.line,
        });
    }
    Some(block)
}

/// Our sections of a file.
pub(crate) fn blocks(text: &str) -> Line<Vec<Block>> {
    let sections = sections(text)?;
    // A value of ours may become a line of a WireGuard file, so it holds no line end.
    let ours = sections.iter().filter(|s| kind_of(s).is_some());
    let mut options = ours.flat_map(|s| &s.options);
    let control = |w: &String| w.chars().any(char::is_control);
    if let Some(option) = options.find(|o| o.words.iter().any(control)) {
        return Err(bad(option.line));
    }
    let all = sections.iter().enumerate();
    Ok(all.filter_map(|(at, s)| block(at, s)).collect())
}

/// The networks of `uci/network`; one that cannot be read is left out and named.
pub(crate) fn networks(
    blocks: &[Block],
    used: &mut Used,
    into: &mut Vec<Network>,
) -> Vec<(u32, Code)> {
    let mut errors = Vec::new();
    for head in blocks.iter().filter(|b| b.kind == Kind::Interface) {
        let peers: Vec<&Block> = blocks
            .iter()
            .filter(|b| b.kind == Kind::Peer && b.net == head.net)
            .collect();
        let lines: Vec<u32> = peers.iter().map(|b| b.line).collect();
        let read = head
            .net
            .parse()
            .map_err(|_| bad(head.line))
            .and_then(|name| read::network(&name, head, &peers))
            .and_then(|net| {
                used.take(&net, &lines).map_err(bad)?;
                Ok(net)
            });
        match read {
            Ok(net) => into.push(net),
            Err(error) => errors.push(error),
        }
    }
    errors
}

fn quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// The lines of one setting.
fn lines(kind: Kind, field: &Field) -> String {
    let Some(value) = &field.value else {
        return String::new();
    };
    if field.key == "Endpoint" {
        let (host, port) = value.rsplit_once(':').unwrap_or((value, ""));
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = if port.is_empty() {
            String::new()
        } else {
            format!("\toption endpoint_port {}\n", quoted(port))
        };
        return format!("\toption endpoint_host {}\n{port}", quoted(host));
    }
    let (list, name) = option(kind, field);
    if list {
        return value
            .split(", ")
            .map(|v| format!("\tlist {name} {}\n", quoted(v)))
            .collect();
    }
    let value = match value.as_str() {
        "on" | "yes" if SWITCHES.contains(&field.key) => "1",
        "off" if SWITCHES.contains(&field.key) => "0",
        other => other,
    };
    format!("\toption {name} {}\n", quoted(value))
}

/// The text of a UCI file, changed in single sections and options.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Uci {
    text: String,
}

impl Uci {
    fn new_at(text: &str) -> Line<Self> {
        sections(text)?;
        Ok(Self {
            text: text.to_owned(),
        })
    }

    pub(crate) fn new(text: &str) -> Result<Self, Code> {
        Self::new_at(text).map_err(|(_, code)| code)
    }

    /// Takes out every section that wgrest would not have written: in the same file netifd
    /// would act on it.
    pub(crate) fn keep_ours(&mut self) {
        let all = sections(&self.text).unwrap_or_default();
        for (at, section) in all.iter().enumerate().rev() {
            if kind_of(section).is_none() {
                self.remove(at);
            }
        }
    }

    fn section(&self, at: usize) -> Option<Section> {
        sections(&self.text).ok()?.into_iter().nth(at)
    }

    /// Puts `new` where the options of these names stand, or behind the last one.
    fn replace(&mut self, at: usize, names: &[&str], new: &str) {
        let Some(section) = self.section(at) else {
            return;
        };
        let found: Vec<Range<usize>> = section
            .options
            .iter()
            .filter(|o| o.words.get(1).is_some_and(|w| names.contains(&w.as_str())))
            .map(|o| o.at.clone())
            .collect();
        let mut to = found.first().map_or(section.end(), |f| f.start);
        for range in found.into_iter().rev() {
            self.text.replace_range(range, "");
        }
        to = to.min(self.text.len());
        if !new.is_empty() && !self.text.get(..to).is_none_or(|t| t.ends_with('\n')) {
            self.text.insert(to, '\n');
            to += 1;
        }
        self.text.insert_str(to, new);
    }
}

impl std::fmt::Display for Uci {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl Doc for Uci {
    fn blocks(&self) -> Vec<Block> {
        blocks(&self.text).unwrap_or_default()
    }

    fn set(&mut self, at: usize, field: &Field) {
        let Some((kind, _)) = self.section(at).as_ref().and_then(kind_of) else {
            return;
        };
        let new = lines(kind, field);
        if field.key == "Endpoint" {
            self.replace(at, &["endpoint_host", "endpoint_port"], &new);
            return;
        }
        let (_, name) = option(kind, field);
        self.replace(at, &[&name], &new);
        // netifd starts an interface by itself; these two tell it what ours is to be.
        if kind == Kind::Interface && field.key == "Stopped" {
            let disabled = field.value.as_ref().map(|_| "\toption disabled '1'\n");
            self.replace(at, &["disabled"], disabled.unwrap_or_default());
        }
        if kind == Kind::Interface && field.key == "Engine" {
            let proto = if field.value.is_some() {
                "none"
            } else {
                "wireguard"
            };
            self.replace(at, &["proto"], &format!("\toption proto '{proto}'\n"));
        }
    }

    fn switch(&mut self, at: usize, off: bool) {
        let disabled = if off { "\toption disabled '1'\n" } else { "" };
        self.replace(at, &["disabled"], disabled);
    }

    fn remove(&mut self, at: usize) {
        let Ok(all) = sections(&self.text) else {
            return;
        };
        let Some(section) = all.get(at) else { return };
        let mut start = section.head.start;
        let end = all.get(at + 1).map_or(self.text.len(), |s| s.head.start);
        let above = self.text.get(..start).unwrap_or_default();
        if end == self.text.len() && above.ends_with("\n\n") {
            start -= 1;
        }
        self.text.replace_range(start..end, "");
    }

    fn append(&mut self, kind: Kind, net: &str, id: &str, off: bool, fields: &[Field]) {
        let head = match kind {
            Kind::Interface => {
                let fvpnq = fields
                    .iter()
                    .any(|f| f.key == "Engine" && f.value.is_some());
                let proto = if fvpnq { "none" } else { "wireguard" };
                format!(
                    "config interface {}\n\toption proto '{proto}'\n",
                    quoted(net)
                )
            }
            Kind::Peer => format!(
                "config wireguard_{net} {}\n",
                quoted(&format!("wgrest_{id}"))
            ),
            Kind::Server => "config server 'server'\n".to_owned(),
            Kind::Admin => "config admin\n".to_owned(),
            Kind::Token => "config token\n".to_owned(),
            Kind::ForestVpn | Kind::Host | Kind::Other => return,
        };
        if !self.text.is_empty() {
            while !self.text.ends_with("\n\n") {
                self.text.push('\n');
            }
        }
        self.text.push_str(&head);
        for field in fields {
            self.text.push_str(&lines(kind, field));
        }
        let stopped = fields
            .iter()
            .any(|f| f.key == "Stopped" && f.value.is_some());
        if off || stopped {
            self.text.push_str("\toption disabled '1'\n");
        }
    }
}

#[cfg(test)]
mod tests;

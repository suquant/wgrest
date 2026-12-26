//! `wgrest init`: the unattended start. It reads `setup.conf` and the environment and adds only
//! what is missing, so a second run changes nothing.

use std::collections::BTreeSet;
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::conf;
use wgrest_core::model::{
    Certificate, Change, Etag, Network, NewNetwork, OtherFirewalls, Reachable, Secret, SettingsEdit,
};
use wgrest_core::netplan;
use wgrest_core::tunnel::{FirewallTool, Neighbour};
use wgrest_core::wire::{Answer, ChangeAsk, Do, PresetAsk};
use wgrest_host::net;
use wgrest_host::store_files::FileStore;

use super::shell::{Done, Fail, Shell};
use super::words;

/// Where the settings lie.
pub const SETUP: &str = "/etc/wgrest/setup.conf";

/// The settings, as text: each is checked where it is used.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// `WGREST_ADDRESS`, or `Address` under `[Server]`.
    pub address: Option<String>,
    /// `WGREST_PORT`, or `ListenPort` under `[Interface]`.
    pub port: Option<String>,
    /// `WGREST_RANGE`, or `Address` under `[Interface]`.
    pub range: Option<String>,
    /// `Name` under `[Admin]`: from the file only.
    pub admin: Option<String>,
    /// `Password` under `[Admin]`: from the file only, and gone from it once the keeper has it.
    pub password: Option<Secret>,
}

/// The machine as `init` needs it.
pub struct Here {
    /// The file that a preset password is taken out of.
    pub setup: PathBuf,
    /// UDP ports that another program, another WireGuard file or a NAT rule has.
    pub taken: BTreeSet<u16>,
    /// WireGuard files that are not wgrest's.
    pub others: Vec<String>,
    /// Those of them that can be taken over.
    pub takeable: Vec<String>,
    /// Networks of wgrest's own whose file cannot be read.
    pub damaged: Vec<String>,
    /// The rules that the other firewalls of this machine need, as commands, and whether they
    /// are for the host of a container.
    pub firewalls: fn() -> (Vec<String>, bool),
}

/// The port that a first network gets when nothing has it.
const PORT: u16 = 51820;
/// Where WireGuard keeps its files.
const WIREGUARD: &str = "/etc/wireguard";

/// The local ports of a table of `/proc/net/udp`.
fn udp_ports(table: &str) -> impl Iterator<Item = u16> + '_ {
    table.lines().skip(1).filter_map(|line| {
        let local = line.split_whitespace().nth(1)?;
        u16::from_str_radix(local.rsplit_once(':')?.1, 16).ok()
    })
}

/// The UDP ports that a rule of `iptables-save` or `nft list ruleset` leads elsewhere. No
/// socket holds such a port, as with a container that is published without a proxy.
pub fn nat_ports(rules: &str) -> impl Iterator<Item = u16> + '_ {
    let leads = |line: &&str| {
        let has = |word| line.contains(word);
        has("udp") && (has("DNAT") || has("REDIRECT") || has("dnat") || has("redirect"))
    };
    rules.lines().filter(leads).flat_map(|line| {
        // One port, `80,90:99` of iptables or `{ 80, 90-99 }` of nft.
        let after = line.split_once("dport").map_or("", |(_, rest)| rest);
        let after = after.strip_prefix('s').unwrap_or(after).trim_start();
        let ports = match after.strip_prefix('{') {
            Some(set) => set.split_once('}').map_or("", |(ports, _)| ports),
            None => after.split_whitespace().next().unwrap_or_default(),
        };
        ports.split(',').flat_map(|range| {
            let mut ends = range.trim().split([':', '-']).map(str::parse::<u16>);
            let first = ends.next().and_then(Result::ok);
            let last = ends.next().and_then(Result::ok).or(first);
            first.zip(last).into_iter().flat_map(|(a, b)| a..=b)
        })
    })
}

/// What a program prints; nothing where it is not there.
fn printed(program: &str, args: &[&str]) -> String {
    let said = std::process::Command::new(program).args(args).output();
    said.map_or_else(
        |_| String::new(),
        |o| String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

impl Here {
    /// This machine.
    pub fn this_machine() -> Self {
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        let mut taken: BTreeSet<u16> = ["/proc/net/udp", "/proc/net/udp6"]
            .iter()
            .flat_map(|p| udp_ports(&read(p)).collect::<Vec<_>>())
            .collect();
        for (program, args) in [
            ("iptables-save", &["-t", "nat"][..]),
            ("nft", &["list", "ruleset"][..]),
        ] {
            taken.extend(nat_ports(&printed(program, args)));
        }
        let mut here = Self {
            setup: SETUP.into(),
            taken,
            others: Vec::new(),
            takeable: Vec::new(),
            damaged: Vec::new(),
            firewalls: firewall_rules,
        };
        here.look(Path::new(WIREGUARD));
        here
    }

    /// Notes the WireGuard files of a folder and their ports.
    pub fn look(&mut self, folder: &Path) {
        for (name, text) in files(folder) {
            self.taken.extend(conf::ports(&text));
            match offered(&name, &text) {
                None => {}
                Some(None) if conf::ours(&text) => self.damaged.push(name),
                Some(can) => {
                    // The keeper takes no link for a file.
                    let path = folder.join(format!("{name}.conf"));
                    if can.is_some() && path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                        self.takeable.push(name.clone());
                    }
                    self.others.push(name);
                }
            }
        }
        self.others.sort();
        self.takeable.sort();
        self.damaged.sort();
    }
}

/// The WireGuard files: each name and text.
fn files(folder: &Path) -> impl Iterator<Item = (String, String)> {
    let files = std::fs::read_dir(folder).into_iter().flatten();
    files.flatten().filter_map(|file| {
        let path = file.path();
        let name = path
            .file_name()?
            .to_str()?
            .strip_suffix(".conf")?
            .to_owned();
        let text = std::fs::read(&path).unwrap_or_default();
        Some((name, String::from_utf8_lossy(&text).into_owned()))
    })
}

/// What the page offers of a file while there is no network: its own, if it can be taken over.
/// A file with which this server is a client is not offered anywhere.
pub fn offered(name: &str, text: &str) -> Option<Option<Network>> {
    if conf::client(text) {
        return None;
    }
    let name = name.parse().ok();
    Some(name.and_then(|name| conf::network(&name, text).ok()))
}

/// A command as it is typed.
fn command(rule: &Neighbour) -> String {
    let program = match rule.tool {
        FirewallTool::Iptables => "iptables",
        FirewallTool::Ip6tables => "ip6tables",
        FirewallTool::Ufw => "ufw",
        FirewallTool::FirewallCmd => "firewall-cmd",
    };
    let words = rule.add.iter().map(|w| {
        if w.contains(' ') {
            format!("'{w}'")
        } else {
            w.clone()
        }
    });
    std::iter::once(program.to_owned())
        .chain(words)
        .collect::<Vec<_>>()
        .join(" ")
}

/// What the keeper adds once it may, or in a container what the host's admin has to.
fn firewall_rules() -> (Vec<String>, bool) {
    let (Ok(loaded), Ok(mut facts)) = (FileStore::default().peek(), net::facts()) else {
        return (Vec::new(), false);
    };
    let container = std::mem::take(&mut facts.container);
    let mut state = loaded.state;
    // Without a network of ours, the rules are those of the files that wait to be taken over.
    if state.networks.is_empty() {
        let waiting =
            files(Path::new(WIREGUARD)).filter_map(|(name, text)| offered(&name, &text).flatten());
        state.networks.extend(waiting);
    }
    state.server.other_firewalls = OtherFirewalls::Manage;
    let rules = netplan::neighbours(&state, &facts);
    (rules.iter().map(command).collect(), container)
}

/// The line of the first thing that cannot be read.
pub fn parse(text: &str) -> Result<Settings, usize> {
    let mut settings = Settings::default();
    let mut block = "";
    for (number, line) in (1..).zip(text.lines()) {
        let line = line.trim();
        if line.starts_with('[') {
            block = line;
            if !matches!(block, "[Server]" | "[Interface]" | "[Admin]") {
                return Err(number);
            }
            continue;
        }
        // Our own keys stand behind `#`, as in every file of ours; other comments are free.
        let bare = line.strip_prefix('#').map_or(line, str::trim_start);
        let Some((key, value)) = bare.split_once('=') else {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            return Err(number);
        };
        let value = Some(value.trim().to_owned()).filter(|v| !v.is_empty());
        match (block, key.trim()) {
            ("[Server]", "Address") => settings.address = value,
            ("[Interface]", "ListenPort") => settings.port = value,
            ("[Interface]", "Address") => settings.range = value,
            ("[Admin]", "Name") => settings.admin = value,
            ("[Admin]", "Password") => settings.password = value.map(Secret::new),
            _ if line.starts_with('#') => {}
            _ => return Err(number),
        }
    }
    Ok(settings)
}

/// The file, with what the environment says over it.
pub fn read(path: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Settings, Fail> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let mut settings = parse(&text).map_err(|line| {
        let mut values = Values::new();
        values.insert("file".to_owned(), Value::Text(path.display().to_string()));
        values.insert("line".to_owned(), Value::Number(line as u64));
        Fail::Said(words::sentence(Code::FileInvalid, &values))
    })?;
    if env("WGREST_PASSWORD").is_some() {
        return Err(Fail::Said(format!(
            "A password is taken only from {SETUP}, not from the environment."
        )));
    }
    for (name, into) in [
        ("WGREST_ADDRESS", &mut settings.address),
        ("WGREST_PORT", &mut settings.port),
        ("WGREST_RANGE", &mut settings.range),
    ] {
        if let Some(value) = env(name).filter(|v| !v.is_empty()) {
            *into = Some(value);
        }
    }
    Ok(settings)
}

/// Adds what the server lacks.
pub fn run(shell: &mut Shell, settings: &Settings, here: &Here) -> Done {
    let address = settings.address.as_deref().map(str::parse).transpose()?;
    let port = settings
        .port
        .as_deref()
        .map(|p| p.parse().map_err(|_| Fail::from(Code::PortInvalid)))
        .transpose()?;
    let range = settings
        .range
        .as_deref()
        .map(|r| serde_json::from_value(r.into()).map_err(|_| Fail::from(Code::RangeInvalid)))
        .transpose()?;
    let state = shell.state()?;
    // Behind a router or a cloud's NAT nobody here knows it; then the first login by the page sets it.
    let own = state.server.leaves_from.filter(|_| address.is_none());
    let address = match own {
        Some(own) => Some(own.to_string().parse()?),
        None => address,
    };
    if state.server.address.is_none() && address.is_some() {
        let edit = SettingsEdit {
            address,
            ..Default::default()
        };
        let etag = Etag::Is(state.server.etag);
        change(shell, Change::EditSettings { etag, edit })?;
        match own {
            Some(own) => shell.say(format_args!("Devices will reach this server at {own}."))?,
            None => shell.say("The address is set.")?,
        }
    }
    // A network of our own would sit on a port that nothing in front of this server lets in,
    // so it is made only for whoever names a port or a range.
    let wait = port.is_none() && range.is_none() && !here.takeable.is_empty();
    if state.networks.is_empty() && !here.damaged.is_empty() {
        shell.say(format_args!(
            "{}.conf is a network of wgrest that cannot be read, so no new network was made. \
             Put the file right, then run: {}",
            words::clean(&here.damaged.join(".conf, ")),
            words::command(state.server.container, "network adopt <name>")
        ))?;
    } else if state.networks.is_empty() && wait {
        left_alone(shell, here)?;
    } else if state.networks.is_empty() {
        // The keeper knows the ports of its own networks only.
        let free = (PORT..u16::MAX).find(|p| !here.taken.contains(p));
        let new = NewNetwork {
            port: port.or(free.filter(|p| *p != PORT)),
            range,
            ..Default::default()
        };
        change(shell, Change::AddNetwork(new))?;
        first_network(shell, here)?;
    }
    if let Some(password) = &settings.password {
        if std::fs::metadata(&here.setup)?.permissions().mode() & 0o077 != 0 {
            let file = here.setup.display();
            let container = shell.state()?.server.container;
            let chmod = words::typed(container, &format!("chmod 600 {file}"));
            let init = words::command(container, "init");
            return Err(Fail::Said(format!(
                "The password in {file} is not taken: others on this server can read it. Put a \
                 new one there, then run: {chmod}; {init}"
            )));
        }
        let name = settings.admin.as_deref().unwrap_or("admin").parse()?;
        let ask = PresetAsk {
            name,
            password: password.clone(),
        };
        let Answer::Done = shell.ask(Do::PresetPassword(ask))? else {
            return Err(Code::KeeperAway.into());
        };
        forget_password(&here.setup)?;
    }
    Ok(())
}

/// Says what was made and what stands between it and the devices.
fn first_network(shell: &mut Shell, here: &Here) -> Done {
    let state = shell.state()?;
    let Some(made) = state.networks.first() else {
        return Ok(());
    };
    let (name, port) = (made.name.clone(), made.port);
    let adopt = words::command(state.server.container, "network adopt <name>");
    shell.say(format_args!(
        "The first network is made: {name}, UDP {port}."
    ))?;
    if !here.others.is_empty() {
        let names = words::clean(&here.others.join(", "));
        shell.say(if here.takeable.is_empty() {
            format!(
                "WireGuard is set up here already ({names}): wgrest left it alone and cannot take \
                 it over as it is. To see why, run: {adopt}"
            )
        } else {
            format!(
                "WireGuard is set up here already ({names}): wgrest left it alone; the page can \
                 take it over, or: {adopt}."
            )
        })?;
    }
    outside(shell, here, Some(port))
}

/// Says that the WireGuard of this server was left as it is, and how to go on.
fn left_alone(shell: &mut Shell, here: &Here) -> Done {
    shell.say(format_args!(
        "WireGuard is here already ({}). wgrest left it as it is and made no second network.",
        words::clean(&here.takeable.join(", "))
    ))?;
    let container = shell.state()?.server.container;
    shell.say(format_args!(
        "To take it over, press \"Look at it\" in the dashboard, or run: {}",
        words::command(container, "network adopt <name>")
    ))?;
    shell.say(format_args!(
        "For a network of wgrest's own instead, run: {}",
        words::command(container, "network add")
    ))?;
    outside(shell, here, None)
}

/// The other firewalls and the ports to open; `udp` is that of the network just made.
fn outside(shell: &mut Shell, here: &Here, udp: Option<u16>) -> Done {
    let state = shell.state()?;
    let (rules, host) = (here.firewalls)();
    if !rules.is_empty() {
        shell.say(match (host, udp) {
            (true, _) => "Run these on the host so that devices get through:",
            (false, Some(_)) => "Another firewall is on; these rules are added to it:",
            (false, None) => {
                "Another firewall is on; these rules are added to it, those for devices when the \
                 network is taken over:"
            }
        })?;
        for rule in &rules {
            shell.say(rule)?;
        }
        // The consent is taken now: without it the devices would lose the internet on the day
        // the network is taken over.
        if !host {
            let edit = SettingsEdit {
                other_firewalls: Some(OtherFirewalls::Manage),
                ..Default::default()
            };
            let etag = Etag::Is(shell.state()?.server.etag);
            change(shell, Change::EditSettings { etag, edit })?;
        }
    }
    if matches!(state.server.certificate, Certificate::Off(_)) {
        return Ok(());
    }
    let page = state.server.listen.rsplit_once(':').map_or("443", |p| p.1);
    let anywhere = state.server.reachable == Reachable::Anywhere;
    let zone = rules.iter().find_map(|r| {
        let mut words = r.strip_prefix("firewall-cmd ")?.split(' ');
        words.find(|w| w.starts_with("--zone="))
    });
    // Its rules of ours let the page in from the VPN's own ranges only.
    if let Some(zone) = zone.filter(|_| anywhere) {
        shell.say(format_args!(
            "firewalld lets the dashboard in through the VPN only. To reach it from outside:\n\
             firewall-cmd {zone} --add-port={page}/tcp\n\
             firewall-cmd --permanent {zone} --add-port={page}/tcp"
        ))?;
    }
    match udp {
        Some(udp) => shell.say(format_args!(
            "In your provider's panel, open TCP {page} and UDP {udp}."
        )),
        None => shell.say(format_args!("In your provider's panel, open TCP {page}.")),
    }
}

/// Takes the preset password out of the file, which keeps its other lines.
fn forget_password(setup: &Path) -> io::Result<()> {
    let text = std::fs::read_to_string(setup)?;
    let password = |line: &str| {
        let bare = line.trim().trim_start_matches('#').trim_start();
        matches!(bare.split_once('='), Some((key, _)) if key.trim() == "Password")
    };
    let kept: String = text
        .split_inclusive('\n')
        .filter(|l| !password(l))
        .collect();
    // A link stays one: the file it leads to is the one that holds the password.
    let setup = std::fs::canonicalize(setup)?;
    let new = setup.with_extension("conf.new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(kept.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(new, &setup)?;
    // Or a power cut brings the password back.
    std::fs::File::open(setup.parent().unwrap_or(Path::new("/")))?.sync_all()
}

fn change(shell: &mut Shell, change: Change) -> Done {
    shell.write(Do::Change(ChangeAsk {
        change,
        confirm_now: true,
    }))?;
    Ok(())
}

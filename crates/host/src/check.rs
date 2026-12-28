//! The check that sends packets, and its repairs. The order of the steps is the order of a
//! packet's way; behind a broken step of the server nothing is reached.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, SystemTime};

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::model::{Admission, DeviceId, EngineKind, ExitRef, IfName, Network, State};
use wgrest_core::netplan::{exit_resolver, neighbours as wanted_rules, possible, uplink};
use wgrest_core::tunnel::{FirewallTool, IpNet};
use wgrest_core::wire::{
    CheckName, CheckResult, CheckStep, Facts, Fault, FirewallFound, FixStep, Step,
};

use crate::kernel::Kernel;
use crate::seams::Engine;
use crate::text::TextSocket;
use crate::{neighbours, net, netlink, sys};
use tools::port_owner;

mod tools;
mod ways;

/// What the check reads that is not in the facts.
pub(crate) struct Seen {
    /// The kernel can make WireGuard interfaces.
    pub module: bool,
    /// The wall clock is synchronised.
    pub clock_ok: bool,
    /// Packets that came to each network's port since our table was loaded.
    pub arrived: BTreeMap<IfName, u64>,
    /// Seconds since the last handshake on each network that had one.
    pub handshake: BTreeMap<IfName, u64>,
    /// By which interface the kernel would send on a packet to there, from there, that comes in
    /// by that network; none if it would not.
    pub way: fn(IpAddr, IpAddr, &IfName) -> Option<String>,
    /// How long a resolver and a ping are waited for.
    pub patience: Duration,
}

/// Runs the check and reports the steps each time one is done.
pub fn run(
    state: &State,
    device: Option<&DeviceId>,
    progress: &mut dyn FnMut(Vec<CheckStep>),
) -> Result<(), Fault> {
    let facts = net::facts()?;
    let seen = Seen {
        module: Path::new("/sys/module/wireguard").exists(),
        clock_ok: sys::clock_synchronised(),
        arrived: net::arrived().unwrap_or_default(),
        handshake: handshakes(state),
        way: |to, from, net| Some(netlink::route_get(to, from, net).ok()?.device),
        patience: Duration::from_secs(3),
    };
    walk(state, device, &facts, &seen, progress);
    Ok(())
}

/// The engines' word on the last handshakes. Our own count starts again with each change.
pub(crate) fn handshakes(state: &State) -> BTreeMap<IfName, u64> {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let now = since.map_or(0, |d| d.as_secs());
    let (kernel, text) = (Kernel::new(), TextSocket::new("/var/run/forestvpn"));
    let last = |net: &Network| {
        let engine: &dyn Engine = match net.engine {
            EngineKind::Wireguard => &kernel,
            EngineKind::Fvpnq => &text,
        };
        let seen = engine.read(&net.name).ok()??;
        let last = seen.peers.iter().filter_map(|p| p.handshake).max()?;
        Some((net.name.clone(), now.saturating_sub(last)))
    };
    state.networks.iter().filter_map(last).collect()
}

/// One named repair of what the routine last applied. The others are changes of the state or of
/// a unit, which the keeper makes.
pub fn fix(step: FixStep) -> Result<(), Fault> {
    match step {
        FixStep::Forwarding => net::forward_again(),
        FixStep::Nat => net::reload(),
        FixStep::Engine => Err(Fault::not_ready(Step::Link)),
        FixStep::OtherFirewalls => Err(Fault::not_ready(Step::OtherFirewalls)),
        FixStep::Mtu => Err(Fault::not_ready(Step::Address)),
    }
}

fn values<const N: usize>(all: [(&str, Value); N]) -> Values {
    all.map(|(k, v)| (k.to_owned(), v)).into()
}

fn text(value: impl ToString) -> Value {
    Value::Text(value.to_string())
}

fn fine() -> CheckResult {
    CheckResult::Fine {
        values: Values::new(),
    }
}

fn broken<const N: usize>(code: Code, all: [(&str, Value); N]) -> CheckResult {
    CheckResult::Broken {
        code,
        values: values(all),
    }
}

struct Steps<'a> {
    done: Vec<CheckStep>,
    /// A step of the server is broken: nothing behind it is reached.
    cut: bool,
    progress: &'a mut dyn FnMut(Vec<CheckStep>),
}

impl Steps<'_> {
    fn add(
        &mut self,
        step: CheckName,
        exit: Option<ExitRef>,
        reached: bool,
        test: impl FnOnce() -> CheckResult,
    ) -> bool {
        let result = if reached && !self.cut {
            self.done.push(CheckStep {
                step,
                exit,
                result: CheckResult::Running,
            });
            (self.progress)(self.done.clone());
            let result = test();
            self.done.pop();
            result
        } else {
            CheckResult::NotReached
        };
        let works = !matches!(result, CheckResult::Broken { .. } | CheckResult::NotReached);
        self.done.push(CheckStep { step, exit, result });
        (self.progress)(self.done.clone());
        works
    }

    /// A step of the server: every later one depends on it.
    fn gate(&mut self, step: CheckName, test: impl FnOnce() -> CheckResult) {
        if !self.add(step, None, true, test) {
            self.cut = true;
        }
    }
}

/// What installs the WireGuard module, on a system whose package for it is known.
fn install_command(release: &str, apk: bool) -> Option<&'static str> {
    let ids: Vec<&str> = release
        .lines()
        .filter_map(|l| l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")))
        .flat_map(|v| v.trim_matches('"').split(' '))
        .collect();
    let is = |id| ids.contains(&id);
    if is("openwrt") {
        Some(if apk {
            "apk add kmod-wireguard"
        } else {
            "opkg install kmod-wireguard"
        })
    } else if is("debian") || is("ubuntu") {
        Some("apt install wireguard")
    } else if is("fedora") || is("rhel") {
        Some("dnf install wireguard-tools")
    } else {
        None
    }
}

fn engine(nets: &[&Network], facts: &Facts, seen: &Seen) -> CheckResult {
    for net in nets {
        let name = net.name.as_str();
        let up = facts.links.iter().any(|l| l.name == name && l.up);
        let ours = net.engine == EngineKind::Fvpnq;
        // The kernel's own socket has no owner. One of a program takes our packets even while
        // our interface is up, on another port.
        let owner = port_owner(net.port).filter(|o| !(ours && o == "fv"));
        if let Some(owner) = owner.filter(|o| !up || !o.is_empty()) {
            let port = Value::Number(net.port.into());
            return broken(Code::PortTaken, [("port", port), ("name", text(owner))]);
        }
        if up {
            continue;
        }
        // fvpnq needs no module.
        let code = if seen.module || ours {
            Code::EngineStopped
        } else {
            Code::ModuleMissing
        };
        let mut all = values([("network", text(name))]);
        let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let found = install_command(&release, Path::new("/usr/bin/apk").exists());
        if let Some(command) = found.filter(|_| code == Code::ModuleMissing) {
            all.insert("command".to_owned(), text(command));
        }
        return CheckResult::Broken { code, values: all };
    }
    fine()
}

/// The IPv4 address of the uplink: the one beside its gateway, else the first.
fn uplink_address(facts: &Facts) -> Option<Ipv4Addr> {
    let up = uplink(facts)?;
    let gateway = facts
        .routes
        .iter()
        .filter(|r| r.table == 254 && r.dest.prefix() == 0 && r.device == up)
        .find_map(|r| r.gateway);
    let own: Vec<&IpNet> = facts
        .links
        .iter()
        .filter(|l| l.name == up)
        .flat_map(|l| &l.addresses)
        .filter(|a| a.addr().is_ipv4())
        .collect();
    let beside = gateway.and_then(|g| own.iter().find(|a| a.contains(g)));
    match beside.or(own.first())?.addr() {
        IpAddr::V4(four) => Some(four),
        IpAddr::V6(_) => None,
    }
}

fn port(nets: &[&Network], facts: &Facts, seen: &Seen) -> CheckResult {
    let silent = nets.iter().find(|n| {
        let counted = seen.arrived.get(&n.name).is_some_and(|count| *count > 0);
        !counted && !seen.handshake.contains_key(&n.name)
    });
    let Some(net) = silent else {
        let mut all = Values::new();
        if let Some(net) = nets.first() {
            all.insert("port".to_owned(), Value::Number(net.port.into()));
        }
        if let Some(ago) = nets
            .iter()
            .filter_map(|n| seen.handshake.get(&n.name))
            .min()
        {
            all.insert("ago".to_owned(), Value::Number(*ago));
        }
        return CheckResult::Fine { values: all };
    };
    let number = ("port", Value::Number(net.port.into()));
    match uplink_address(facts) {
        // The provider's own shared range: nothing from outside gets in.
        Some(a) if a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64 => {
            broken(Code::NoPublicAddress, [number])
        }
        Some(a) if a.is_private() => broken(Code::NoPackets, [number, ("address", text(a))]),
        _ => broken(Code::NoPackets, [number]),
    }
}

/// The card the devices leave by, which the commands of the page name.
fn card(facts: &Facts) -> Option<(String, Value)> {
    uplink(facts).map(|name| ("uplink".to_owned(), text(name)))
}

fn forwarding(state: &State, facts: &Facts) -> CheckResult {
    let on = |name: &str| {
        std::fs::read_to_string(Path::new("/proc/sys").join(name)).is_ok_and(|v| v.trim() == "1")
    };
    if on("net/ipv4/ip_forward") && (!state.server.ipv6 || on("net/ipv6/conf/all/forwarding")) {
        fine()
    } else {
        CheckResult::Broken {
            code: Code::ForwardingOff,
            values: card(facts).into_iter().collect(),
        }
    }
}

fn tool_name(tool: FirewallTool) -> &'static str {
    match tool {
        FirewallTool::Iptables | FirewallTool::Ip6tables => "Docker",
        FirewallTool::Ufw => "ufw",
        FirewallTool::FirewallCmd => "firewalld",
    }
}

fn firewalls(nets: &[&Network], state: &State, facts: &Facts, seen: &Seen) -> CheckResult {
    let mut state = state.clone();
    // What would have to stand, whether an admin has agreed yet or not.
    state.server.other_firewalls = wgrest_core::model::OtherFirewalls::Manage;
    let wanted = wanted_rules(&state, facts);
    let missing = neighbours::missing(&wanted);
    // One whose chain accepts what has no rule is in nobody's way.
    if let Some(rule) = missing.iter().find(|r| neighbours::drops(r)) {
        let mut all = values([("name", text(tool_name(rule.tool)))]);
        all.extend(card(facts));
        return CheckResult::Broken {
            code: Code::DroppedBy,
            values: all,
        };
    }
    // Another's chain may let us through by a rule of its own: this cannot be read for sure,
    // except that a handshake came in.
    let heard = !nets.is_empty() && nets.iter().all(|n| seen.handshake.contains_key(&n.name));
    let passed = if heard {
        net::input_drops(&facts.firewalls)
    } else {
        Vec::new()
    };
    let other = facts.firewalls.iter().find_map(|f| match f {
        FirewallFound::Drop { table, chain } if !passed.contains(f) => {
            Some(format!("{table} {chain}"))
        }
        _ => None,
    });
    match (other, wanted.first()) {
        (Some(name), _) => {
            let mut all = values([("name", text(name))]);
            all.extend(card(facts));
            CheckResult::Warn {
                code: Code::DroppedBy,
                values: all,
            }
        }
        (None, Some(rule)) if missing.is_empty() => {
            let name = tool_name(rule.tool);
            let rules = wanted.iter().filter(|r| tool_name(r.tool) == name).count();
            CheckResult::Fine {
                values: values([
                    ("name", text(name)),
                    ("rules", Value::Number(rules.try_into().unwrap_or(0))),
                ]),
            }
        }
        _ => fine(),
    }
}

fn nat(facts: &Facts) -> CheckResult {
    // On a router NAT is fw4's.
    if facts.openwrt {
        return CheckResult::NotTested;
    }
    let mut pass = sys::Pass::default();
    let table = ["list", "table", "inet", "wgrest"];
    // The rewrite of the devices' questions is NAT too: without it no page opens.
    let stands = neighbours::output(&mut pass, "nft", &table)
        .is_some_and(|t| t.contains("masquerade") && t.contains("map @dns4"));
    if stands {
        match uplink_address(facts) {
            Some(a) => CheckResult::Fine {
                values: values([("address", text(a))]),
            },
            None => fine(),
        }
    } else {
        broken(Code::NatMissing, [])
    }
}

/// The first range of a network or a site that something else has too, and whose it is.
fn clash(state: &State, facts: &Facts) -> Option<(IpNet, String)> {
    let mut ranges: Vec<(IpNet, String)> = Vec::new();
    for net in &state.networks {
        let name = net
            .title
            .as_ref()
            .map_or(net.name.to_string(), ToString::to_string);
        let six = net.address6.filter(|_| state.server.ipv6);
        let own = std::iter::once(net.address4).chain(six);
        ranges.extend(own.map(|r| (r.network(), name.clone())));
    }
    let networks = ranges.len();
    for device in state.networks.iter().flat_map(|n| &n.devices) {
        // A single address is one of the device's own, in the network's range or not.
        let lans = device.site_lan.iter().filter(|r| {
            let whole = if r.addr().is_ipv4() { 32 } else { 128 };
            r.prefix() > 0 && r.prefix() < whole
        });
        ranges.extend(lans.map(|r| (r.network(), device.name.to_string())));
    }
    let resolvers: Vec<IpAddr> = state
        .exits
        .iter()
        .map(|e| exit_resolver(state, e).into())
        .collect();
    for (index, (range, name)) in ranges.iter().enumerate() {
        let twice = ranges
            .iter()
            .skip(index + 1)
            .any(|(r, _)| r.overlaps(range));
        // A wider route behind a gateway loses to ours and takes nothing from it.
        let route = facts.routes.iter().any(|r| {
            r.table == 254
                && r.dest.prefix() > 0
                && !state.networks.iter().any(|n| n.name.as_str() == r.device)
                && r.dest.overlaps(range)
                && (r.gateway.is_none() || r.dest.prefix() >= range.prefix())
        });
        let resolver = index < networks && resolvers.iter().any(|r| range.contains(*r));
        if twice || route || resolver {
            return Some((*range, name.clone()));
        }
    }
    None
}

/// Every step of the check, for one device's way or for all.
pub(crate) fn walk(
    state: &State,
    device: Option<&DeviceId>,
    facts: &Facts,
    seen: &Seen,
    progress: &mut dyn FnMut(Vec<CheckStep>),
) {
    let state = &*possible(state, facts);
    let found = device.and_then(|id| {
        state.networks.iter().find_map(|n| {
            let device = n.devices.iter().find(|d| &d.id == id)?;
            Some((n, device))
        })
    });
    let nets: Vec<&Network> = match found {
        Some((net, _)) => vec![net],
        None => state.networks.iter().filter(|n| !n.stopped).collect(),
    };
    let device_asked = device;
    let device = found.map(|(_, d)| d);
    let mut steps = Steps {
        done: Vec::new(),
        cut: false,
        progress,
    };
    if device_asked.is_some() {
        steps.gate(CheckName::Device, || match device {
            Some(d) if matches!(d.admission, Admission::Active(_)) => fine(),
            // Why it may not connect is its own state on the page, not a fault of the server.
            Some(_) => CheckResult::NotTested,
            None => broken(Code::NotFound, []),
        });
    }
    // Without a network nothing of ours stands: there is nothing that could be missing.
    let none = state.networks.is_empty();
    let unless_none = |test: &dyn Fn() -> CheckResult| match none {
        true => CheckResult::NotTested,
        false => test(),
    };
    steps.gate(CheckName::Engine, || {
        unless_none(&|| engine(&nets, facts, seen))
    });
    // No packet yet hides nothing: what follows can be tested from here.
    steps.add(CheckName::Port, None, true, || {
        unless_none(&|| port(&nets, facts, seen))
    });
    steps.gate(CheckName::Forwarding, || {
        if none && !state.server.forestvpn_apps {
            return CheckResult::NotTested;
        }
        forwarding(state, facts)
    });
    steps.gate(CheckName::OtherFirewalls, || {
        firewalls(&nets, state, facts, seen)
    });
    steps.gate(CheckName::Nat, || unless_none(&|| nat(facts)));
    steps.gate(CheckName::AddressClash, || match clash(state, facts) {
        Some((range, name)) => broken(
            Code::AddressClash,
            [("range", text(range)), ("name", text(name))],
        ),
        None => fine(),
    });
    ways::walk(&mut steps, state, &nets, device, facts, seen);
    steps.add(CheckName::Clock, None, true, || {
        if seen.clock_ok {
            fine()
        } else {
            CheckResult::Warn {
                code: Code::ClockUnsure,
                values: Values::new(),
            }
        }
    });
    if state.server.forestvpn_apps {
        // What the apps' switch says is the engine's to tell, and `live` has it.
        steps.add(CheckName::Apps, None, true, || CheckResult::NotTested);
    }
}

#[cfg(test)]
mod tests;

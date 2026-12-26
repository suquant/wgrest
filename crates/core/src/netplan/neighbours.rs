//! Our rules in Docker's, ufw's and firewalld's own lists. A `drop` there beats an `accept` of
//! ours, so the rule goes where the drop is, in that program's own words.

use super::{exit_interface, ranges, uplink, APPS4, APPS6, FORESTVPN_INTERFACE};
use crate::model::{Certificate, OtherFirewalls, Reachable, ServerDns, State};
use crate::tunnel::{FirewallTool, Neighbour};
use crate::wire::{Facts, FirewallFound, LinkFact};

/// The rules that should stand, once an admin has agreed; none before.
pub fn neighbours(state: &State, facts: &Facts) -> Vec<Neighbour> {
    let mut out = Vec::new();
    // On a router the firewall is fw4's and lives in UCI.
    if state.server.other_firewalls != OtherFirewalls::Manage || facts.openwrt {
        return out;
    }
    let nets: Vec<&str> = state
        .networks
        .iter()
        .filter(|n| !n.stopped)
        .map(|n| n.name.as_str())
        .collect();
    // With nothing to carry only ufw is told something: to let the page in.
    let carries = !nets.is_empty() || state.server.forestvpn_apps;
    let exits: Vec<String> = state.exits.iter().map(|e| exit_interface(e.id())).collect();
    for found in &facts.firewalls {
        match found {
            FirewallFound::Docker { ipv6 } if carries => {
                docker(
                    &mut out,
                    state,
                    facts,
                    &nets,
                    &exits,
                    *ipv6 && state.server.ipv6,
                );
            }
            // In a container these two belong to the host.
            FirewallFound::Ufw if !facts.container => ufw(&mut out, state, facts, &nets),
            FirewallFound::Firewalld { zone } if carries && !facts.container => {
                firewalld(&mut out, state, &nets, &exits, zone);
            }
            _ => {}
        }
    }
    out
}

fn rule(tool: FirewallTool, words: &[&str]) -> Neighbour {
    Neighbour {
        tool,
        add: words.iter().map(|w| (*w).to_owned()).collect(),
    }
}

/// Whether devices or machines that nobody published may sit behind it.
fn way_out(link: &LinkFact) -> bool {
    let reachable = link.addresses.iter().any(|a| match a.addr() {
        std::net::IpAddr::V4(a) => !a.is_loopback() && !a.is_link_local(),
        std::net::IpAddr::V6(a) => !a.is_loopback() && a.segments()[0] & 0xffc0 != 0xfe80,
    });
    !link.bridge && link.name != "lo" && reachable
}

fn docker(
    out: &mut Vec<Neighbour>,
    state: &State,
    facts: &Facts,
    nets: &[&str],
    exits: &[String],
    ipv6: bool,
) {
    // The uplink, other LAN cards, exits and our networks. A bridge only if the default route
    // goes through it.
    let mut ways: Vec<&str> = uplink(facts).into_iter().collect();
    let cards = facts
        .links
        .iter()
        .filter(|l| way_out(l))
        .map(|l| l.name.as_str());
    for name in cards
        .filter(|n| super::exit_of_interface(n).is_none())
        .chain(exits.iter().map(String::as_str))
        .chain(nets.iter().copied())
    {
        if !ways.contains(&name) {
            ways.push(name);
        }
    }
    let tail = ["-m", "comment", "--comment", "wgrest", "-j", "ACCEPT"];
    let answers = ["-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED"];
    let tools: &[FirewallTool] = if ipv6 {
        &[FirewallTool::Iptables, FirewallTool::Ip6tables]
    } else {
        &[FirewallTool::Iptables]
    };
    for tool in tools {
        let mut add = |parts: &[&[&str]]| {
            let words: Vec<&str> = ["-I", "DOCKER-USER"]
                .iter()
                .chain(parts.iter().copied().flatten())
                .chain(&tail)
                .copied()
                .collect();
            out.push(rule(*tool, &words));
        };
        for net in nets {
            for way in &ways {
                add(&[&["-i", net, "-o", way]]);
            }
            add(&[&["-o", net], &answers]);
        }
        if let (true, Some(up)) = (state.server.forestvpn_apps, uplink(facts)) {
            let apps = match tool {
                FirewallTool::Ip6tables => APPS6,
                _ => APPS4,
            };
            let app = FORESTVPN_INTERFACE;
            add(&[&["-i", app, "-o", up, "-s", apps]]);
            add(&[&["-i", up, "-o", app, "-d", apps], &answers]);
        }
    }
}

/// The page's port, if something of ours is served on it to the network.
fn page(state: &State) -> Option<u16> {
    (state.server.web && !matches!(state.server.certificate, Certificate::Off(_)))
        .then(|| state.server.listen.port())
}

fn ufw(out: &mut Vec<Neighbour>, state: &State, facts: &Facts, nets: &[&str]) {
    let mut add = |words: &[&str]| {
        let words: Vec<&str> = words
            .iter()
            .chain(&["comment", "wgrest"])
            .copied()
            .collect();
        out.push(rule(FirewallTool::Ufw, &words));
    };
    for net in nets {
        add(&["route", "allow", "in", "on", net]);
    }
    for net in state.networks.iter().filter(|n| !n.stopped) {
        add(&["allow", &format!("{}/udp", net.port)]);
    }
    if let Some(port) = page(state) {
        match state.server.reachable {
            Reachable::Anywhere => add(&["allow", &format!("{port}/tcp")]),
            Reachable::Vpn => {
                for net in nets {
                    let port = port.to_string();
                    add(&[
                        "allow", "in", "on", net, "to", "any", "port", &port, "proto", "tcp",
                    ]);
                }
            }
        }
    }
    if state.server.dns == ServerDns::Server {
        for net in nets {
            add(&["allow", "in", "on", net, "to", "any", "port", "53"]);
        }
    }
    if let (true, Some(up)) = (state.server.forestvpn_apps, uplink(facts)) {
        let app = FORESTVPN_INTERFACE;
        add(&["route", "allow", "in", "on", app, "out", "on", up]);
    }
}

/// Runtime only: a reload would drop an admin's own runtime rules.
fn firewalld(out: &mut Vec<Neighbour>, state: &State, nets: &[&str], exits: &[String], zone: &str) {
    let zone = format!("--zone={zone}");
    let mut add = |what: String| out.push(rule(FirewallTool::FirewallCmd, &[&zone, &what]));
    let app = state
        .server
        .forestvpn_apps
        .then_some(FORESTVPN_INTERFACE)
        .filter(|app| !exits.iter().any(|e| e == app));
    for interface in nets
        .iter()
        .copied()
        .chain(exits.iter().map(String::as_str))
        .chain(app)
    {
        add(format!("--add-interface={interface}"));
    }
    add("--add-forward".to_owned());
    for net in state.networks.iter().filter(|n| !n.stopped) {
        add(format!("--add-port={}/udp", net.port));
    }
    let mut ports: Vec<(u16, &str)> = page(state).map(|p| (p, "tcp")).into_iter().collect();
    if state.server.dns == ServerDns::Server {
        ports.extend([(53, "udp"), (53, "tcp")]);
    }
    for net in state.networks.iter().filter(|n| !n.stopped) {
        for range in ranges(state, net) {
            let family = if range.addr().is_ipv4() {
                "ipv4"
            } else {
                "ipv6"
            };
            for (port, protocol) in &ports {
                add(format!(
                    "--add-rich-rule=rule family=\"{family}\" source address=\"{}\" port port=\"{port}\" protocol=\"{protocol}\" accept",
                    range.network()
                ));
            }
        }
    }
}

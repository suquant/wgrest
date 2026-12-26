//! The one table `inet wgrest`, as text for `nft -f -`. Every name in it is an `IfName`, which
//! holds no quote and no space; everything else is a number or an address.

use std::collections::BTreeSet;
use std::net::IpAddr;

use super::{
    defaults, exit_addresses, exit_interface, exit_table, known::known, only_its_own, ranges,
    uplink, Source, APPS4, APPS6, FORESTVPN_INTERFACE, MAIN,
};
use crate::model::{ExitId, ExitRef, LanMode, Network, State};
use crate::tunnel::IpNet;
use crate::wire::Facts;

/// The column at which the comments of the proven text stand.
const COMMENT: usize = 103;

struct Text(String);

impl Text {
    fn line(&mut self, line: impl AsRef<str>) {
        self.0.push_str(line.as_ref());
        self.0.push('\n');
    }

    fn noted(&mut self, line: impl AsRef<str>, note: &str) {
        self.line(format!("{:<COMMENT$}# {note}", line.as_ref()));
    }
}

/// `elements = { a, b }; `, or nothing: nft takes no empty list.
fn elements(items: &[String]) -> String {
    if items.is_empty() {
        String::new()
    } else {
        format!("elements = {{ {} }}; ", items.join(", "))
    }
}

fn quoted(name: &str) -> String {
    format!("\"{name}\"")
}

/// One name, or an anonymous set of several.
fn one_of(items: &[String]) -> String {
    match items {
        [one] => one.clone(),
        many => format!("{{ {} }}", many.join(", ")),
    }
}

fn set(name: &str, kind: &str, items: &[String]) -> String {
    format!(
        "set {name} {{ type {kind}; flags interval; {}}}",
        elements(items)
    )
}

/// A device's address stands without its length, as nft lists it.
fn address(range: IpNet) -> String {
    let full = if range.addr().is_ipv4() { 32 } else { 128 };
    if range.prefix() == full {
        range.addr().to_string()
    } else {
        range.to_string()
    }
}

fn private(range: IpNet) -> bool {
    let inside = |text: &str| {
        text.parse::<IpNet>()
            .is_ok_and(|r| r.prefix() <= range.prefix() && r.contains(range.addr()))
    };
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
    ]
    .iter()
    .any(|r| inside(r))
}

/// Sorted, and none inside another: a set of ranges refuses that.
pub(super) fn disjoint(mut all: Vec<IpNet>, v6: bool) -> Vec<String> {
    all.retain(|r| r.addr().is_ipv6() == v6);
    for range in &mut all {
        *range = range.network();
    }
    all.sort_unstable_by_key(|r| (r.addr(), r.prefix()));
    let mut kept: Vec<IpNet> = Vec::new();
    for range in all {
        // Ranges nest or are apart, so of those kept only the last can reach this far.
        if !kept.last().is_some_and(|k| k.overlaps(&range)) {
            kept.push(range);
        }
    }
    kept.into_iter().map(address).collect()
}

/// The private ranges of the main table and our own, with those behind sites. One that got no
/// route stays out: with the rules gone too, a packet for it would leave by the uplink.
fn lan(state: &State, facts: &Facts) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = state
        .networks
        .iter()
        .flat_map(|n| ranges(state, n))
        .collect();
    out.extend(
        facts
            .routes
            .iter()
            .filter(|r| r.table == MAIN && r.dest.prefix() > 0 && private(r.dest))
            .filter(|r| super::exit_of_interface(&r.device).is_none())
            .map(|r| r.dest)
            .filter(|d| state.server.ipv6 || d.addr().is_ipv4()),
    );
    out.extend(super::site_routes(state, facts).map(|(lan, _)| lan));
    out
}

pub(super) fn text(state: &State, facts: &Facts, sources: &[Source]) -> String {
    let apps = state.server.forestvpn_apps;
    let nets: Vec<String> = state
        .networks
        .iter()
        .map(|n| quoted(n.name.as_str()))
        .collect();
    let running: Vec<&Network> = state.networks.iter().filter(|n| !n.stopped).collect();
    let net_set = one_of(&nets);
    let mut exit_ids: Vec<ExitId> = state.exits.iter().map(crate::model::Exit::id).collect();
    // Files by their numbers, ForestVPN last; with the apps on it is there without an exit.
    if apps && !exit_ids.contains(&ExitId::ForestVpn) {
        exit_ids.push(ExitId::ForestVpn);
    }
    exit_ids.sort_unstable_by_key(|id| (*id == ExitId::ForestVpn, exit_table(*id)));
    let exits: Vec<String> = exit_ids
        .iter()
        .map(|id| quoted(&exit_interface(*id)))
        .collect();

    let lan = lan(state, facts);
    let inside: Vec<IpNet> = state
        .networks
        .iter()
        .flat_map(|n| ranges(state, n))
        .chain(sources.iter().map(|s| s.from))
        .collect();
    let known = known(state);
    let v6 = |s: &&Source| s.from.addr().is_ipv6();
    let four: Vec<&Source> = sources.iter().filter(|s| !v6(s)).collect();
    let six: Vec<&Source> = sources.iter().filter(v6).collect();
    let direct = |from: &[&Source]| -> Vec<String> {
        from.iter()
            .filter(|s| s.exit == ExitRef::Direct)
            .map(|s| address(s.from))
            .collect()
    };
    let pass = |from: &[&Source]| -> Vec<String> {
        from.iter()
            .filter_map(|s| match s.exit {
                ExitRef::Via(id) if state.exits.iter().any(|e| e.id() == id) => Some(format!(
                    "{} . {}",
                    address(s.from),
                    quoted(&exit_interface(id))
                )),
                _ => None,
            })
            .collect()
    };
    let asks: Vec<String> = four
        .iter()
        .filter_map(|s| s.asks.map(|r| format!("{} . {r}", address(s.from))))
        .collect();
    let dns: Vec<String> = four
        .iter()
        .filter_map(|s| s.dns.map(|r| format!("{} : {r}", address(s.from))))
        .collect();

    let mut t = Text(String::new());
    t.line("table inet wgrest");
    t.line("delete table inet wgrest");
    t.line("table inet wgrest {");
    t.line(format!(
        "  {}; {}",
        set("lan4", "ipv4_addr", &disjoint(lan.clone(), false)),
        set("lan6", "ipv6_addr", &disjoint(lan, true))
    ));
    t.line(format!(
        "  {}; {}",
        set("inside4", "ipv4_addr", &disjoint(inside.clone(), false)),
        set("inside6", "ipv6_addr", &disjoint(inside, true))
    ));
    t.line(format!(
        "  {}; {}",
        set("known4", "ipv4_addr", &disjoint(known.clone(), false)),
        set("known6", "ipv6_addr", &disjoint(known, true))
    ));
    t.line(format!(
        "  set exits {{ type ifname; {}}}",
        elements(&exits)
    ));
    t.line(format!(
        "  {}; {}",
        set("direct4", "ipv4_addr", &direct(&four)),
        set("direct6", "ipv6_addr", &direct(&six))
    ));
    t.line(format!(
        "  {}; {}",
        set("pass4", "ipv4_addr . ifname", &pass(&four)),
        set("pass6", "ipv6_addr . ifname", &pass(&six))
    ));
    t.line(format!(
        "  {}",
        set("asks4", "ipv4_addr . ipv4_addr", &asks)
    ));
    t.line(format!(
        "  map dns4 {{ type ipv4_addr : ipv4_addr; flags interval; {}}}",
        elements(&dns)
    ));

    t.noted(
        "  chain guard { type filter hook forward priority -10; policy accept;",
        "lock two",
    );
    // Paused, removed or made up, even while the engine still has its key: nothing.
    let strangers: Vec<String> = if nets.is_empty() {
        Vec::new()
    } else {
        vec![
            format!("    iifname {net_set} ip saddr != @known4 counter drop"),
            format!(
                "    iifname {net_set} ip6 saddr != @known6 ip6 saddr != fe80::/10 counter drop"
            ),
        ]
    };
    strangers.iter().for_each(|line| t.line(line));
    let uplink = uplink(facts).map(quoted);
    if apps {
        let mut all = nets.clone();
        all.push(quoted(FORESTVPN_INTERFACE));
        let all = one_of(&all);
        t.line(format!(
            "    iifname {all} ip daddr 169.254.0.0/16 counter drop"
        ));
        t.line(format!(
            "    iifname {all} ip6 daddr fd00:ec2::254 counter drop"
        ));
        // Without an uplink there is no way out for an app device.
        if let Some(up) = &uplink {
            let start = format!("    iifname \"{FORESTVPN_INTERFACE}\" oifname {up}");
            t.noted(
                format!("{start} ip saddr {APPS4} counter accept"),
                "an app device: only out by the uplink",
            );
            let verdict = if state.server.ipv6 {
                "accept"
            } else {
                "reject"
            };
            t.line(format!("{start} ip6 saddr {APPS6} counter {verdict}"));
        }
        let into = format!("    oifname \"{FORESTVPN_INTERFACE}\"");
        let new = "ct state != { established, related } counter drop";
        t.noted(
            format!("{into} ip daddr {APPS4} {new}"),
            "nobody opens a connection to an app device",
        );
        t.line(format!("{into} ip6 daddr {APPS6} {new}"));
    } else if !nets.is_empty() {
        t.noted(
            format!("    iifname {net_set} ip daddr 169.254.0.0/16 counter drop"),
            "the cloud's metadata service",
        );
        t.line(format!(
            "    iifname {net_set} ip6 daddr fd00:ec2::254 counter drop"
        ));
    }
    if nets.is_empty() {
        t.line("    iifname @exits counter drop; }");
    } else {
        t.line("    iifname @exits ct state != { established, related } counter drop");
        t.noted(
            format!("    iifname @exits oifname != {net_set} counter drop"),
            "a network that is gone leaves its addresses to the uplink",
        );
        // Every card with a way out: IPv6 may have its own, and one LAN may be on two of them.
        let from: BTreeSet<String> = defaults(facts)
            .map(|r| quoted(&r.device))
            .filter(|name| !nets.contains(name))
            .collect();
        let from: Vec<String> = from.into_iter().collect();
        let into: Vec<String> = state
            .networks
            .iter()
            .filter(|n| n.lan != LanMode::Routed)
            .map(|n| quoted(n.name.as_str()))
            .collect();
        // A machine on the uplink's network may have a route to ours. Containers here may still,
        // and so may what an admin's own port forward has sent to a device.
        if !from.is_empty() && !into.is_empty() {
            t.noted(
                format!(
                    "    iifname {} oifname {} ct state != {{ established, related }} ct status & dnat == 0 counter drop",
                    one_of(&from),
                    one_of(&into)
                ),
                "the uplink's network opens nothing",
            );
        }
        t.noted(
            format!("    iifname {net_set} ip saddr . ip daddr @asks4 ip saddr . oifname != @pass4 counter drop"),
            "an exit's resolver, only through that exit",
        );
        t.noted(
            format!("    iifname {net_set} ip daddr != @lan4 ip saddr != @direct4 ip saddr . oifname != @pass4 counter drop"),
            "who is in neither set is blocked",
        );
        t.line(format!(
            "    iifname {net_set} ip6 daddr != @lan6 ip6 saddr != @direct6 ip6 saddr . oifname != @pass6 counter drop; }}"
        ));
    }

    let clamped: Vec<String> = nets.iter().chain(&exits).cloned().collect();
    t.line("  chain clamp { type filter hook forward priority -150; policy accept;");
    if clamped.is_empty() {
        t.line("  }");
    } else {
        t.line(format!(
            "    oifname {{ {} }} tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu; }}",
            clamped.join(", ")
        ));
    }

    let own = |v6: bool| -> Vec<String> {
        state
            .networks
            .iter()
            .flat_map(|n| ranges(state, n))
            .filter(|r| r.addr().is_ipv6() == v6)
            .map(|r| r.addr().to_string())
            .collect()
    };
    if !nets.is_empty() {
        t.line("  chain dns { type nat hook prerouting priority -110; policy accept;");
        t.line(format!(
            "    iifname {net_set} ip daddr {} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to ip saddr map @dns4; }}",
            one_of(&own(false))
        ));
    }

    // On a router NAT is fw4's.
    if !facts.openwrt && !nets.is_empty() {
        t.line("  chain nat { type nat hook postrouting priority 90; policy accept;");
        if apps && state.exits.iter().any(|e| e.id() == ExitId::ForestVpn) {
            let (four, six) = exit_addresses(facts);
            let snat = |t: &mut Text, ip: &str, set: &str, to: Option<IpAddr>| {
                if let Some(to) = to {
                    t.line(format!(
                        "    {ip} saddr @{set} oifname \"{FORESTVPN_INTERFACE}\" counter snat {ip} to {to}"
                    ));
                }
            };
            snat(&mut t, "ip", "inside4", four);
            snat(&mut t, "ip6", "inside6", six.filter(|_| state.server.ipv6));
        }
        for net in running.iter().filter(|n| n.lan == LanMode::Routed) {
            for range in ranges(state, net) {
                let ip = if range.addr().is_ipv4() { "ip" } else { "ip6" };
                let lan = if range.addr().is_ipv4() {
                    "lan4"
                } else {
                    "lan6"
                };
                // Not into an exit: its resolver may lie in a wide private route.
                t.line(format!(
                    "    oifname != @exits {ip} saddr {} {ip} daddr @{lan} counter accept",
                    range.network()
                ));
            }
        }
        t.line(format!(
            "    ip saddr @inside4 oifname != {net_set} counter masquerade"
        ));
        t.line(format!(
            "    ip6 saddr @inside6 oifname != {net_set} counter masquerade; }}"
        ));
    }

    t.line("  chain arrived { type filter hook input priority -10; policy accept;");
    strangers.iter().for_each(|line| t.line(line));
    // A question that began while this table was gone is never turned to its resolver, as long as
    // the device keeps its port. A resolver of the server's own would ask it by the uplink.
    let turned: Vec<String> = four
        .iter()
        .filter(|s| s.asks.is_some())
        .filter(|s| s.dns.is_some_and(|r| !own(false).contains(&r.to_string())))
        .map(|s| address(s.from))
        .collect();
    if !turned.is_empty() {
        t.noted(
            format!(
                "    iifname {net_set} ip saddr {{ {} }} ip daddr {} meta l4proto {{ tcp, udp }} th dport 53 ct status & dnat == 0 counter reject",
                turned.join(", "),
                one_of(&own(false))
            ),
            "not to a resolver of the server's own",
        );
    }
    for net in &running {
        t.noted(
            format!("    udp dport {} counter", net.port),
            "for the check",
        );
    }
    let mut pages = Vec::new();
    let lo: Vec<String> = std::iter::once(quoted("lo")).chain(nets.clone()).collect();
    let lo = one_of(&lo);
    let port = state.server.listen.port();
    for range in state.networks.iter().flat_map(|n| ranges(state, n)) {
        let ip = if range.addr().is_ipv4() { "ip" } else { "ip6" };
        pages.push(format!(
            "    iifname != {lo} {ip} daddr {} tcp dport {port} counter drop",
            range.addr()
        ));
    }
    let exits_in = "    iifname @exits ct state != { established, related } counter drop";
    match pages.pop() {
        Some(last) => {
            t.line(exits_in);
            pages.iter().for_each(|line| t.line(line));
            t.line(format!("{last}; }}"));
        }
        None => t.line(format!("{exits_in}; }}")),
    }

    let theirs = state.exits.iter();
    let theirs: Vec<IpAddr> = theirs.flat_map(|e| only_its_own(state, facts, e)).collect();
    if !theirs.is_empty() {
        t.noted(
            "  chain said { type filter hook output priority -10; policy accept;",
            "an error about an exit's answer names a device's peer",
        );
        for (ip, v6) in [("ip", false), ("ip6", true)] {
            let of: BTreeSet<String> = theirs
                .iter()
                .filter(|a| a.is_ipv6() == v6)
                .map(IpAddr::to_string)
                .collect();
            if !of.is_empty() {
                let of: Vec<String> = of.into_iter().collect();
                t.line(format!(
                    "    ct reply {ip} daddr {} oifname != @exits counter drop",
                    one_of(&of)
                ));
            }
        }
        t.line("  }");
    }

    if let Some(user) = facts.web_user {
        t.noted(
            "  chain web { type filter hook output priority -10; policy accept;",
            &format!("{user} is the user wgrest"),
        );
        t.line(format!(
            "    meta skuid {user} ip daddr 169.254.0.0/16 tcp dport != 53 counter drop"
        ));
        t.line(format!(
            "    meta skuid {user} ip6 daddr fd00:ec2::254 counter drop; }}"
        ));
    }
    t.line("}");
    t.0
}

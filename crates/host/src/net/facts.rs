//! What the machine is like: its interfaces, routes, settings and the other firewalls.

use std::path::Path;

use serde_json::Value as Json;

use wgrest_core::model::IfName;
use wgrest_core::wire::{Facts, Fault, FirewallFound, LinkFact};

use crate::neighbours;
use crate::netlink;
use crate::ruleset::listing;
use crate::sys::Pass;

/// The names of the interfaces, of this network namespace.
pub(crate) fn interfaces() -> Vec<String> {
    std::fs::read_to_string("/proc/net/dev")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(name, _)| name.trim().to_owned())
        .collect()
}

/// One interface as the file system shows it, without its addresses.
fn link(name: String) -> LinkFact {
    let folder = Path::new("/sys/class/net").join(&name);
    let read = |file: &str| std::fs::read_to_string(folder.join(file)).unwrap_or_default();
    let flags = read("flags");
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap_or(0);
    LinkFact {
        up: flags & 1 != 0,
        addresses: Vec::new(),
        mtu: read("mtu").trim().parse().unwrap_or(0),
        bridge: folder.join("bridge").exists(),
        name,
    }
}

/// The chains of others at this hook that drop what they do not know.
pub(super) fn drops(listing: &str, found: &[FirewallFound], hook: &str) -> Vec<FirewallFound> {
    let listing: Json = serde_json::from_slice(listing.as_bytes()).unwrap_or_default();
    let has = |wanted: fn(&FirewallFound) -> bool| found.iter().any(wanted);
    // Docker has no rules for what comes in.
    let iptables = has(|f| matches!(f, FirewallFound::Ufw))
        || (hook == "forward" && has(|f| matches!(f, FirewallFound::Docker { .. })));
    let firewalld = has(|f| matches!(f, FirewallFound::Firewalld { .. }));
    listing
        .get("nftables")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let chain = entry.get("chain")?;
            let word = |key: &str| chain.get(key).and_then(Json::as_str).unwrap_or_default();
            let (family, table) = (word("family"), word("table"));
            // Those that are covered by their program's own rules.
            let covered = (iptables && matches!(family, "ip" | "ip6") && table == "filter")
                || (firewalld && table == "firewalld")
                || table == "wgrest";
            (word("hook") == hook && word("policy") == "drop" && !covered).then(|| {
                FirewallFound::Drop {
                    table: table.to_owned(),
                    chain: word("name").to_owned(),
                }
            })
        })
        .collect()
}

pub(crate) fn setting(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().to_owned())
}

/// The other firewalls that can drop our traffic.
fn firewalls() -> Vec<FirewallFound> {
    use wgrest_core::tunnel::FirewallTool::{Ip6tables, Iptables};
    let mut pass = Pass::default();
    let mut found = Vec::new();
    if neighbours::docker_program(&mut pass, Iptables).is_some() {
        let ipv6 = neighbours::docker_program(&mut pass, Ip6tables).is_some();
        found.push(FirewallFound::Docker { ipv6 });
    }
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    if setting(&read("/etc/ufw/ufw.conf"), "ENABLED").is_some_and(|v| v == "yes") {
        found.push(FirewallFound::Ufw);
    }
    if Path::new("/run/firewalld").exists() || Path::new("/run/firewalld.pid").exists() {
        // ponytail: the default zone stands for the uplink's; asking firewall-cmd costs a
        // second of Python at each look.
        let zone = setting(&read("/etc/firewalld/firewalld.conf"), "DefaultZone")
            .unwrap_or_else(|| "public".to_owned());
        found.push(FirewallFound::Firewalld { zone });
    }
    let listing = chains(&mut pass);
    let through = drops(&listing, &found, "forward");
    let into = drops(&listing, &found, "input");
    found.extend(through);
    found.extend(into);
    found
}

fn chains(pass: &mut Pass) -> String {
    listing(pass, "nft", &["-j", "list", "chains"]).unwrap_or_default()
}

/// Those of the found firewalls that drop what comes in: a handshake shows that they let us in.
pub(crate) fn input_drops(found: &[FirewallFound]) -> Vec<FirewallFound> {
    drops(&chains(&mut Pass::default()), found, "input")
}

/// Whether the kernel has IPv6: one started with `ipv6.disable=1` has none.
pub(super) fn has_ipv6() -> bool {
    Path::new("/proc/sys/net/ipv6").exists()
}

/// What the machine says without netlink: links without addresses, settings, firewalls.
fn local_facts() -> Facts {
    let links: Vec<LinkFact> = interfaces().into_iter().map(link).collect();
    let sysctls = std::iter::once("default")
        .chain(links.iter().map(|l| l.name.as_str()))
        .filter_map(|interface| {
            let name = format!("net/ipv6/conf/{interface}/accept_ra");
            let value = std::fs::read_to_string(Path::new("/proc/sys").join(&name)).ok()?;
            Some((name, value.trim().to_owned()))
        })
        .collect();
    let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    Facts {
        sysctls,
        firewalls: firewalls(),
        container: ["/.dockerenv", "/run/.containerenv"]
            .iter()
            .any(|p| Path::new(p).exists()),
        web_user: users
            .lines()
            .filter_map(|l| l.strip_prefix("wgrest:"))
            .find_map(|l| l.split(':').nth(1)?.parse().ok()),
        openwrt: Path::new("/etc/openwrt_release").exists(),
        no_ipv6: !has_ipv6(),
        links,
        routes: Vec::new(),
    }
}

/// What the machine is like now.
pub fn facts() -> Result<Facts, Fault> {
    let mut facts = local_facts();
    for link in &mut facts.links {
        // A name that no file of ours could have still counts as an interface.
        if let Ok(name) = link.name.parse::<IfName>() {
            link.addresses = netlink::addr_list(&name)?;
        }
    }
    facts.routes = netlink::route_list()?;
    Ok(facts)
}

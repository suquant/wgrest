//! Facts, the steps of the plan, clean-up and events. Only our own things are touched: the table
//! `inet wgrest`, rules and routes of protocol 119, rules tagged `wgrest` elsewhere, and what
//! `fv` leaves behind for `fvpn0`.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use ring::digest::{digest, SHA256};
use serde_json::Value as Json;

use wgrest_core::change::mtu;
use wgrest_core::code::Code;
use wgrest_core::model::{IfName, Network};
use wgrest_core::netplan::exit_of_interface;
use wgrest_core::tunnel::{NetPlan, PlanLink, PlanRoute, Target};
use wgrest_core::wire::{Facts, Fault, Kind, RouteFact, Step};

use crate::neighbours::{self, output};
use crate::netlink::{self, Event};
use crate::ruleset;
use crate::sys::{self, Pass};

mod facts;
mod leftovers;

pub use facts::facts;
pub(crate) use facts::{has_ipv6, input_drops, interfaces, setting};
pub use leftovers::remove as remove_leftovers;

/// What we remember of the machine: nothing that a restart may not lose.
pub(crate) const RUN: &str = "/run/wgrest";
/// The routing protocol number of our rules and routes.
const PROTOCOL: u8 = 119;

/// Why the routine should run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    /// Something changed.
    Changed,
    /// Something of ours was deleted.
    Deleted,
}

/// Gives a network's interface its addresses and MTU and brings it up. May be repeated.
// ponytail: an address that is no longer wanted stays; `apply(plan, Step::Address)` removes it.
pub fn up(net: &Network) -> Result<(), Fault> {
    netlink::addr_add(&net.name, net.address4, true)?;
    if let Some(address) = net.address6.filter(|_| has_ipv6()) {
        netlink::addr_add(&net.name, address, true)?;
    }
    netlink::link_set(&net.name, mtu(net, &Facts::default()).into(), true)
}

fn fault(step: Step, code: Code, kind: Kind) -> Fault {
    Fault {
        step,
        network: None,
        code,
        values: BTreeMap::new(),
        kind,
    }
}

/// Runs `nft`. A missing program leaves the machine not ready; a refused text is put back.
fn nft(pass: &mut Pass, step: Step, args: &[&str], input: &[u8]) -> Result<String, Fault> {
    match sys::run(pass, "nft", args, input) {
        Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(_) => Err(fault(step, Code::NotApplied, Kind::Refused)),
        Err(_) => Err(fault(step, Code::NotReady, Kind::NotReady)),
    }
}

/// The counts of the lines `udp dport ... counter`, in their order.
fn counts(listing: &str) -> Vec<u64> {
    let listing: Json = serde_json::from_slice(listing.as_bytes()).unwrap_or_default();
    listing
        .get("nftables")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let expr = entry.get("rule")?.get("expr")?.as_array()?;
            expr.iter()
                .any(|e| {
                    e.pointer("/match/left/payload/field")
                        .is_some_and(|f| f == "dport")
                })
                .then_some(())?;
            // A rule that only counts ends there: no verdict comes after it.
            expr.last()?.pointer("/counter/packets")?.as_u64()
        })
        .collect()
}

/// The record of the loaded table: the hash of the text given, of the text that `nft` lists, and
/// the networks of the counting lines.
struct Loaded {
    given: String,
    listed: String,
    networks: Vec<String>,
}

fn hash(text: &str) -> String {
    let sum = digest(&SHA256, text.as_bytes());
    sum.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Writes a file that only root reads: the devices' addresses are nobody else's to know.
pub(crate) fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    options.open(path)?.write_all(text.as_bytes())
}

fn record(name: &str) -> String {
    std::fs::read_to_string(Path::new(RUN).join(name)).unwrap_or_default()
}

fn note(step: Step, name: &str, text: &str) -> Result<(), Fault> {
    std::fs::create_dir_all(RUN)
        .and_then(|()| write_private(&Path::new(RUN).join(name), text))
        .map_err(|_| fault(step, Code::DiskFull, Kind::NotReady))
}

fn loaded() -> Loaded {
    let text = record("guard");
    let mut lines = text.lines().map(str::to_owned);
    Loaded {
        given: lines.next().unwrap_or_default(),
        listed: lines.next().unwrap_or_default(),
        networks: lines.collect(),
    }
}

/// How many packets have come to each network's port since our table was loaded, which starts
/// the count anew. The keeper keeps the time a count last went up.
pub fn arrived() -> Result<BTreeMap<IfName, u64>, Fault> {
    let args = ["-j", "list", "chain", "inet", "wgrest", "arrived"];
    let listing = nft(&mut Pass::default(), Step::Guard, &args, &[])?;
    Ok(loaded()
        .networks
        .iter()
        .zip(counts(&listing))
        .filter_map(|(name, count)| Some((name.parse().ok()?, count)))
        .collect())
}

const LIST: [&str; 5] = ["-s", "list", "table", "inet", "wgrest"];

/// The generation of the rules at which our table was last seen to stand, and its text.
static STOOD: Mutex<Option<(ruleset::Generation, String)>> = Mutex::new(None);

/// Loads the table whole, unless it stands as it was loaded.
fn guard(plan: &NetPlan) -> Result<(), Fault> {
    let mut pass = Pass::default();
    let was = loaded();
    let given = hash(&plan.nft);
    // Read before the look: a change beside it is seen the next time.
    let generation = ruleset::generation();
    let seen = generation.map(|now| (now, given.clone()));
    let stood = || STOOD.lock().unwrap_or_else(PoisonError::into_inner);
    if was.given == given && seen.is_some() && *stood() == seen {
        return Ok(());
    }
    // Another text is loaded whatever stands: no listing for it.
    if was.given == given && output(&mut pass, "nft", &LIST).is_some_and(|t| hash(&t) == was.listed)
    {
        *stood() = seen;
        return Ok(());
    }
    nft(&mut pass, Step::Guard, &["-f", "-"], plan.nft.as_bytes())?;
    let listed = nft(&mut pass, Step::Guard, &LIST, &[])?;
    // One load is one generation. After more than that the listing may be of a table that
    // somebody else has changed since: it is no measure, and the next run loads again.
    let now = ruleset::generation();
    let alone = match (generation, now) {
        (Some((before, _)), Some((after, _))) => after == before.wrapping_add(1),
        _ => true,
    };
    let listed = if alone { hash(&listed) } else { String::new() };
    let mut text = format!("{given}\n{listed}\n");
    for link in plan.links.iter().filter(|l| l.range_route) {
        text += &link.name;
        text += "\n";
    }
    note(Step::Guard, "guard", &text)?;
    note(Step::Guard, "guard.nft", &plan.nft)
}

/// Loads the table that was loaded last, again.
pub(crate) fn reload() -> Result<(), Fault> {
    let text = record("guard.nft");
    if text.is_empty() {
        return Err(Fault::not_ready(Step::Guard));
    }
    nft(
        &mut Pass::default(),
        Step::Guard,
        &["-f", "-"],
        text.as_bytes(),
    )
    .map(drop)
}

/// What to take away and what to add, to have `want` for `have`.
fn difference<'a, T: PartialEq>(have: &'a [T], want: &'a [T]) -> (Vec<&'a T>, Vec<&'a T>) {
    (
        have.iter().filter(|h| !want.contains(h)).collect(),
        want.iter().filter(|w| !have.contains(w)).collect(),
    )
}

/// The first fault of all of them: one that fails does not keep the rest undone.
fn all(results: impl IntoIterator<Item = Result<(), Fault>>) -> Result<(), Fault> {
    let results: Vec<_> = results.into_iter().collect();
    results.into_iter().collect()
}

/// The exit tables' locks first, then the rules that lead into them.
fn policy(plan: &NetPlan) -> Result<(), Fault> {
    let locks = plan
        .routes
        .iter()
        .filter(|r| r.target == Target::Unreachable);
    all(locks.map(netlink::route_add))?;
    let have = netlink::rule_list()?;
    let (stale, new) = difference(&have, &plan.rules);
    // The new before the old, so that no device is without its rule in between.
    all(new.into_iter().map(netlink::rule_add))?;
    all(stale.into_iter().map(netlink::rule_del))
}

/// A route as we made it, from what the kernel lists.
fn ours(route: &RouteFact) -> PlanRoute {
    PlanRoute {
        table: route.table,
        dest: route.dest,
        target: if matches!(route.device.as_str(), "" | "lo") {
            Target::Unreachable
        } else {
            Target::Device(route.device.clone())
        },
        metric: (route.metric != 0).then_some(route.metric),
        src: None,
    }
}

/// Whether the kernel's route is the wanted one: it gives IPv6 routes a metric of its own.
fn same_route(have: &PlanRoute, want: &PlanRoute) -> bool {
    have.table == want.table
        && have.dest == want.dest
        && have.target == want.target
        && (want.metric.is_none() || have.metric == want.metric)
}

fn routes(plan: &NetPlan) -> Result<(), Fault> {
    let present = interfaces();
    let wanted = plan.routes.iter().filter(|r| match &r.target {
        Target::Device(device) => present.contains(device),
        Target::Unreachable => true,
    });
    all(wanted.map(netlink::route_add))?;
    let have = netlink::route_list()?;
    let stale = have
        .iter()
        .filter(|r| r.protocol == PROTOCOL)
        .map(ours)
        .filter(|r| !plan.routes.iter().any(|w| same_route(r, w)));
    all(stale.map(|r| netlink::route_del(&r)))
}

fn parse_name(name: &str, step: Step) -> Result<IfName, Fault> {
    name.parse()
        .map_err(|_| fault(step, Code::NotApplied, Kind::Refused))
}

/// Makes the missing interfaces and removes those of exits that are gone.
fn make_links(plan: &NetPlan) -> Result<(), Fault> {
    let present = interfaces();
    let new = plan.links.iter().filter(|l| !present.contains(&l.name));
    let added = all(new.map(|l| netlink::link_add(&parse_name(&l.name, Step::Link)?)));
    let gone = present.iter().filter(|name| {
        name.starts_with("wgx")
            && exit_of_interface(name).is_some()
            && !plan.links.iter().any(|l| &l.name == *name)
    });
    all([
        added,
        all(gone.map(|name| netlink::link_del(&parse_name(name, Step::Link)?))),
    ])
}

fn address(link: &PlanLink) -> Result<(), Fault> {
    let name = parse_name(&link.name, Step::Address)?;
    // Where IPv6 is switched off for new interfaces, ours takes no address of it.
    let off = format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6");
    if link.addresses.iter().any(|a| a.addr().is_ipv6())
        && std::fs::read_to_string(&off).is_ok_and(|v| v.trim() == "1")
    {
        // If it cannot be written, adding the address says so.
        let _ = std::fs::write(&off, "0");
    }
    for address in &link.addresses {
        netlink::addr_add(&name, *address, link.range_route)?;
    }
    match netlink::addr_list(&name) {
        Ok(have) => {
            let stale = have.iter().filter(|a| {
                let link_local = matches!(a.addr(), std::net::IpAddr::V6(six)
                    if six.segments().first().is_some_and(|s| s & 0xffc0 == 0xfe80));
                !link_local && !link.addresses.contains(a)
            });
            all(stale.map(|a| netlink::addr_del(&name, *a)))?;
        }
        // Until the kernel's list can be read, what is too much stays.
        Err(e) if e.code == Code::NotReady => {}
        Err(e) => return Err(e),
    }
    netlink::link_set(&name, link.mtu, true)
}

/// Writes the settings that differ. Forwarding only goes on behind a guard that stands.
fn forwarding(settings: &[(String, String)]) -> Result<(), Fault> {
    let off = |kind| fault(Step::Forwarding, Code::ForwardingOff, kind);
    let mut guarded = None;
    let mut kept = Ok(());
    for (name, value) in settings {
        let path = Path::new("/proc/sys").join(name);
        let Ok(now) = std::fs::read_to_string(&path) else {
            // The interface of an exit that is not there yet.
            if name.ends_with("/rp_filter") || name.ends_with("/accept_ra") {
                continue;
            }
            return Err(off(Kind::NotReady));
        };
        if now.trim() == value {
            continue;
        }
        if name.ends_with("forward") || name.ends_with("forwarding") {
            // IPv6 forwarding would take the server's own IPv6, if `accept_ra` stayed 1.
            if name.contains("ipv6") {
                kept.clone()?;
            }
            let stands = *guarded
                .get_or_insert_with(|| output(&mut Pass::default(), "nft", &LIST).is_some());
            if !stands {
                return Err(off(Kind::NotReady));
            }
        }
        let written = std::fs::write(&path, value).map_err(|_| off(Kind::NotReady));
        if name.ends_with("/accept_ra") {
            // No fault where forwarding is on already, as in a container that may write nothing.
            kept = kept.and(written);
        } else {
            written?;
        }
    }
    Ok(())
}

/// Sets what was set last, again.
pub(crate) fn forward_again() -> Result<(), Fault> {
    let settings: Vec<(String, String)> = record("sysctls")
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    if settings.is_empty() {
        return Err(Fault::not_ready(Step::Forwarding));
    }
    forwarding(&settings)
}

/// Makes one step of the plan true. The steps in their order: a later one counts on the ones
/// before it. A link of a network that another engine makes is left out of the plan by the
/// caller for the link step.
pub fn apply(plan: &NetPlan, step: Step) -> Result<(), Fault> {
    match step {
        Step::Guard => guard(plan),
        Step::Policy => policy(plan),
        Step::Link => make_links(plan),
        Step::Address => all(plan.links.iter().map(address)),
        Step::Routes => routes(plan),
        Step::OtherFirewalls => neighbours::apply(&plan.neighbours),
        Step::Forwarding => {
            let text: String = plan
                .sysctls
                .iter()
                .map(|(n, v)| format!("{n}={v}\n"))
                .collect();
            note(Step::Forwarding, "sysctls", &text)?;
            forwarding(&plan.sysctls)
        }
        // Devices are the engines'; the rest are not steps of the plan.
        _ => Ok(()),
    }
}

/// Removes all that is ours. Forwarding and `accept_ra` stay: Docker may need them by now.
pub fn clean() -> Result<(), Fault> {
    let mut pass = Pass::default();
    let table = nft(
        &mut pass,
        Step::Guard,
        &["-f", "-"],
        b"table inet wgrest\ndelete table inet wgrest\n",
    )
    .map(drop);
    let rules = netlink::rule_list().and_then(|r| all(r.iter().map(netlink::rule_del)));
    let routes = netlink::route_list().and_then(|r| {
        let ours = r.iter().filter(|r| r.protocol == PROTOCOL).map(ours);
        all(ours.map(|r| netlink::route_del(&r)))
    });
    let exits = interfaces()
        .into_iter()
        .filter(|n| n.starts_with("wgx") && exit_of_interface(n).is_some());
    let links = all(exits.map(|n| netlink::link_del(&parse_name(&n, Step::Link)?)));
    let others = neighbours::apply(&[]);
    let theirs = leftovers::remove();
    for name in ["guard", "guard.nft", "sysctls", "firewalld"] {
        // Nothing to remove is as good.
        let _ = std::fs::remove_file(Path::new(RUN).join(name));
    }
    all([table, others, theirs, rules, routes, links])
}

/// Collects the kernel's events: those of 300 ms are one, a deletion does not wait.
fn collect(events: &mpsc::Receiver<Event>, wake: &mpsc::Sender<Wake>, patience: Duration) {
    while let Ok(first) = events.recv() {
        let mut said = match first {
            Event::Deleted => Wake::Deleted,
            Event::Changed | Event::Lost => Wake::Changed,
        };
        let end = Instant::now() + patience;
        while said != Wake::Deleted && first != Event::Lost {
            match events.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(Event::Deleted) => said = Wake::Deleted,
                // Anything may have happened: run at once.
                Ok(Event::Lost) | Err(RecvTimeoutError::Timeout) => break,
                Ok(Event::Changed) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        if wake.send(said).is_err() {
            return;
        }
    }
}

/// The kernel's events, collected.
pub fn wake() -> Result<mpsc::Receiver<Wake>, Fault> {
    let events = netlink::events()?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || collect(&events, &sender, Duration::from_millis(300)));
    Ok(receiver)
}

#[cfg(test)]
mod tests;

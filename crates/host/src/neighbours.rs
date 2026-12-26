//! Our rules in Docker's, ufw's and firewalld's own lists: added with that program's own tool,
//! tagged, read back without starting ufw or firewall-cmd, and removed when not wanted.

use std::path::Path;

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::tunnel::{FirewallTool, Neighbour};
use wgrest_core::wire::{Fault, Kind, Step};

use crate::net::{setting, write_private};
use crate::ruleset::listing;
use crate::sys::{self, Pass};

const CHAIN: &str = "DOCKER-USER";
const TAG: &str = "wgrest";
/// The tag as ufw writes a comment into its files: in hex.
const UFW_TAG: &str = "comment=776772657374";
/// Where `ufw` keeps the rules it was given.
const UFW_FILES: [&str; 2] = ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"];
/// firewalld has no tags, so what was added is noted; a restart empties both. A line is `ours` or
/// `theirs`, then the words: what an admin had set himself is not ours to take away.
const FIREWALLD_NOTE: &str = "/run/wgrest/firewalld";

fn refused(tool: &str) -> Fault {
    let mut values = Values::new();
    values.insert("name".to_owned(), Value::Text(tool.to_owned()));
    Fault {
        step: Step::OtherFirewalls,
        network: None,
        code: Code::DroppedBy,
        values,
        kind: Kind::NotReady,
    }
}

/// The program's output, if it ran and was content.
pub(crate) fn output(pass: &mut Pass, program: &str, args: &[&str]) -> Option<String> {
    let out = sys::run(pass, program, args, &[]).ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The programs of a family: the plain one, and the legacy one if the machine has its tables
/// already. Merely listing with it would make them.
pub(crate) fn programs(v6: bool) -> impl Iterator<Item = &'static str> {
    let (names, plain, legacy) = if v6 {
        (
            "/proc/net/ip6_tables_names",
            "ip6tables",
            "ip6tables-legacy",
        )
    } else {
        ("/proc/net/ip_tables_names", "iptables", "iptables-legacy")
    };
    let used = std::fs::read_to_string(names).is_ok_and(|t| !t.is_empty());
    std::iter::once(plain).chain(used.then_some(legacy))
}

/// The iptables that holds Docker's chain: the image's plain one, or the legacy one.
pub(crate) fn docker_program(pass: &mut Pass, tool: FirewallTool) -> Option<&'static str> {
    programs(tool == FirewallTool::Ip6tables)
        .find(|p| listing(pass, p, &["-w", "3", "-S", CHAIN]).is_some())
}

/// The words of a rule, so that one that `iptables -S` prints in another order is the same.
fn sorted<'a>(words: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut words: Vec<&str> = words.into_iter().map(|w| w.trim_matches('"')).collect();
    words.sort_unstable();
    words
}

/// The rules of the chain that carry our tag, each as its words behind the chain's name.
fn tagged(listing: &str) -> Vec<Vec<&str>> {
    listing
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let ours = words
                .windows(2)
                .any(|w| matches!(w, ["--comment", c] if c.trim_matches('"') == TAG));
            match words.as_slice() {
                ["-A", CHAIN, rest @ ..] if ours => Some(rest.to_vec()),
                _ => None,
            }
        })
        .collect()
}

/// The arguments of a wanted iptables rule behind `-I DOCKER-USER`.
fn body(wanted: &Neighbour) -> Vec<&str> {
    wanted.add.iter().skip(2).map(String::as_str).collect()
}

fn docker(pass: &mut Pass, tool: FirewallTool, wanted: &[Neighbour]) -> Result<(), Fault> {
    let wanted: Vec<&Neighbour> = wanted.iter().filter(|n| n.tool == tool).collect();
    let Some(program) = docker_program(pass, tool) else {
        return if wanted.is_empty() {
            Ok(())
        } else {
            Err(refused("Docker"))
        };
    };
    let text = listing(pass, program, &["-w", "3", "-S", CHAIN]).ok_or(refused("Docker"))?;
    let have = tagged(&text);
    let mut run = |action: &str, words: &[&str]| {
        let mut args = vec!["-w", "3", action, CHAIN];
        args.extend(words.iter().map(|w| w.trim_matches('"')));
        output(pass, program, &args)
            .map(drop)
            .ok_or(refused("Docker"))
    };
    for rule in &have {
        let words = sorted(rule.iter().copied());
        if !wanted.iter().any(|w| sorted(body(w)) == words) {
            run("-D", rule)?;
        }
    }
    for want in wanted {
        let words = sorted(body(want));
        if !have.iter().any(|r| sorted(r.iter().copied()) == words) {
            run("-I", &body(want))?;
        }
    }
    Ok(())
}

/// What `user.rules` lets in or through from and to anywhere: each as the words that `ufw` takes
/// to add it, and whether it carries our tag. A line reads
/// `### tuple ### [route:]allow proto dport dst sport src direction[_in][!out_out] [comment=...]`.
fn ufw_tuples(text: &str) -> Vec<(Vec<String>, bool)> {
    let mut out: Vec<(Vec<String>, bool)> = Vec::new();
    let any = |range: &str| matches!(range, "0.0.0.0/0" | "::/0");
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let ["###", "tuple", "###", action, proto, port, to, "any", from, way, tag @ ..] =
            words.as_slice()
        else {
            continue;
        };
        let route = *action == "route:allow";
        if !(route || *action == "allow") || !any(to) || !any(from) || tag.len() > 1 {
            continue;
        }
        let ours = tag == [UFW_TAG];
        let mut add = if route {
            vec!["route", "allow"]
        } else {
            vec!["allow"]
        };
        let (into, out_of) = way.split_once('!').unwrap_or((way, ""));
        let into = into.strip_prefix("in_");
        let out_of = out_of.strip_prefix("out_");
        let port_proto = format!("{port}/{proto}");
        match into {
            Some(interface) => {
                add.extend(["in", "on", interface]);
                add.extend(out_of.iter().flat_map(|o| ["out", "on", o]));
                if *port != "any" {
                    add.extend(["to", "any", "port", port]);
                    if *proto != "any" {
                        add.extend(["proto", proto]);
                    }
                }
            }
            None => add.push(&port_proto),
        }
        let add: Vec<String> = add.into_iter().map(str::to_owned).collect();
        // The same rule stands once for IPv4 and once for IPv6.
        match out.iter_mut().find(|(rule, _)| *rule == add) {
            Some((_, tagged)) => *tagged |= ours,
            None => out.push((add, ours)),
        }
    }
    out
}

fn ufw_present() -> Vec<(Vec<String>, bool)> {
    let text: String = UFW_FILES
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .collect();
    ufw_tuples(&text)
}

/// A wanted ufw rule without its comment.
fn plain(wanted: &Neighbour) -> &[String] {
    let keep = wanted.add.len().saturating_sub(2);
    wanted.add.get(..keep).unwrap_or_default()
}

fn ufw(pass: &mut Pass, wanted: &[Neighbour]) -> Result<(), Fault> {
    let wanted: Vec<&Neighbour> = wanted
        .iter()
        .filter(|n| n.tool == FirewallTool::Ufw)
        .collect();
    let have = ufw_present();
    let mut run = |args: &[&str]| output(pass, "ufw", args).map(drop).ok_or(refused("ufw"));
    for (rule, _) in have.iter().filter(|(_, ours)| *ours) {
        if wanted.iter().any(|w| plain(w) == rule.as_slice()) {
            continue;
        }
        let mut args: Vec<&str> = rule.iter().map(String::as_str).collect();
        // `ufw delete allow ...`, but `ufw route delete allow ...`.
        let at = usize::from(args.first() == Some(&"route"));
        args.insert(at, "delete");
        run(&args)?;
    }
    for want in wanted {
        // An admin's own rule that says the same is enough: adding ours would put our tag on it,
        // and take it away later.
        if !have.iter().any(|(r, _)| r.as_slice() == plain(want)) {
            run(&want.add.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
    }
    Ok(())
}

fn firewalld_note() -> Vec<(bool, Vec<String>)> {
    std::fs::read_to_string(FIREWALLD_NOTE)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (whose, words) = l.split_once('\u{1f}')?;
            let words = words.split('\u{1f}').map(str::to_owned).collect();
            Some((whose == "ours", words))
        })
        .collect()
}

/// Whether the kernel still has what firewalld was given: a reload of firewalld drops what was
/// added at run time.
fn firewalld_holds(pass: &mut Pass, rules: &[(bool, Vec<String>)]) -> bool {
    let mut interfaces = rules
        .iter()
        .flat_map(|(_, words)| words)
        .filter_map(|w| w.strip_prefix("--add-interface="))
        .peekable();
    // Without one there is nothing to look for.
    if interfaces.peek().is_none() {
        return true;
    }
    let kernel = listing(pass, "nft", &["list", "table", "inet", "firewalld"]).unwrap_or_default();
    interfaces.all(|interface| kernel.contains(&format!("\"{interface}\"")))
}

fn firewalld(pass: &mut Pass, wanted: &[Neighbour]) -> Result<(), Fault> {
    let wanted: Vec<Vec<String>> = wanted
        .iter()
        .filter(|n| n.tool == FirewallTool::FirewallCmd)
        .map(|n| n.add.clone())
        .collect();
    let noted = firewalld_note();
    let holds = firewalld_holds(pass, &noted);
    if noted.iter().map(|(_, r)| r).eq(&wanted) && holds {
        return Ok(());
    }
    // `--add-port=1/udp` as `--remove-port=1/udp` or `--query-port=1/udp`.
    let mut run = |action: &str, rule: &[String]| {
        let words: Vec<String> = rule
            .iter()
            .map(|w| w.replacen("--add-", action, 1))
            .collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        output(pass, "firewall-cmd", &words)
    };
    for (_, rule) in noted
        .iter()
        .filter(|(ours, r)| *ours && !wanted.contains(r))
    {
        // What a reload has dropped already cannot be removed.
        run("--remove-", rule);
    }
    let mut text = String::new();
    let mut result = Ok(());
    for rule in &wanted {
        let before = noted.iter().find(|(_, r)| r == rule);
        let ours = before.is_some_and(|(ours, _)| *ours) || run("--query-", rule).is_none();
        if ours && (!holds || before.is_none()) && run("--add-", rule).is_none() {
            // What was added all the same has to be noted, or it would stay for good.
            result = Err(refused("firewalld"));
            continue;
        }
        text += if ours { "ours" } else { "theirs" };
        text += &format!("\u{1f}{}\n", rule.join("\u{1f}"));
    }
    let write =
        std::fs::create_dir_all(Path::new(FIREWALLD_NOTE).parent().unwrap_or(Path::new("/")))
            .and_then(|()| write_private(Path::new(FIREWALLD_NOTE), &text));
    write.map_err(|_| refused("firewalld")).and(result)
}

/// Whether the chain in which this rule is missing drops what has no rule. Docker sets that only
/// if it was the one to switch forwarding on; ufw has a setting for each way.
pub(crate) fn drops(rule: &Neighbour) -> bool {
    let mut pass = Pass::default();
    let accepts = match rule.tool {
        FirewallTool::Iptables | FirewallTool::Ip6tables => docker_program(&mut pass, rule.tool)
            .and_then(|p| output(&mut pass, p, &["-w", "3", "-S", "FORWARD"]))
            .is_some_and(|l| l.starts_with("-P FORWARD ACCEPT")),
        FirewallTool::Ufw => {
            let key = if rule.add.first().is_some_and(|w| w == "route") {
                "DEFAULT_FORWARD_POLICY"
            } else {
                "DEFAULT_INPUT_POLICY"
            };
            let settings = std::fs::read_to_string("/etc/default/ufw").unwrap_or_default();
            setting(&settings, key).is_some_and(|v| v.trim_matches('"') == "ACCEPT")
        }
        FirewallTool::FirewallCmd => false,
    };
    !accepts
}

/// The wanted rules that do not stand.
pub(crate) fn missing(wanted: &[Neighbour]) -> Vec<Neighbour> {
    let mut pass = Pass::default();
    let ufw_have = ufw_present();
    let noted = firewalld_note();
    let holds = firewalld_holds(&mut pass, &noted);
    let mut listings = [None, None];
    let tools = [FirewallTool::Iptables, FirewallTool::Ip6tables];
    for (tool, listing) in tools.into_iter().zip(&mut listings) {
        if wanted.iter().any(|w| w.tool == tool) {
            *listing = docker_program(&mut pass, tool)
                .and_then(|p| output(&mut pass, p, &["-w", "3", "-S", CHAIN]));
        }
    }
    let [four, six] = listings;
    let stands = |want: &Neighbour, listing: &Option<String>| {
        let words = sorted(body(want));
        listing
            .as_deref()
            .is_some_and(|l| tagged(l).into_iter().any(|r| sorted(r) == words))
    };
    wanted
        .iter()
        .filter(|w| match w.tool {
            FirewallTool::Iptables => !stands(w, &four),
            FirewallTool::Ip6tables => !stands(w, &six),
            FirewallTool::Ufw => !ufw_have.iter().any(|(r, _)| r.as_slice() == plain(w)),
            FirewallTool::FirewallCmd => !holds || !noted.iter().any(|(_, r)| *r == w.add),
        })
        .cloned()
        .collect()
}

/// Adds the wanted rules and removes tagged ones that are not wanted.
pub fn apply(wanted: &[Neighbour]) -> Result<(), Fault> {
    let mut pass = Pass::default();
    // One firewall that refuses does not keep the rules out of the others.
    let results = [
        docker(&mut pass, FirewallTool::Iptables, wanted),
        docker(&mut pass, FirewallTool::Ip6tables, wanted),
        ufw(&mut pass, wanted),
        firewalld(&mut pass, wanted),
    ];
    results.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tagged_rules_of_the_chain_are_ours_in_any_order() {
        let listing = "-N DOCKER-USER\n\
            -A DOCKER-USER -s 100.80.0.0/12 -i fvpn0 -o eth0 -m comment --comment wgrest -j ACCEPT\n\
            -A DOCKER-USER -i wg0 -m comment --comment fvpn_exitnat -j ACCEPT\n\
            -A DOCKER-USER -i wg0 -j ACCEPT\n\
            -A DOCKER-USER -i wg1 -m comment --comment \"wgrest\" -j ACCEPT\n";
        let got = tagged(listing);
        assert_eq!(got.len(), 2);
        let want = "-i fvpn0 -o eth0 -s 100.80.0.0/12 -m comment --comment wgrest -j ACCEPT";
        assert_eq!(
            got.first().map(|r| sorted(r.iter().copied())),
            Some(sorted(want.split(' ')))
        );
    }

    // As ufw 0.36 writes them.
    #[test]
    fn ufw_tuples_read_back_as_the_words_that_add_them() {
        let text = "\
### tuple ### route:allow any any 0.0.0.0/0 any 0.0.0.0/0 in_wg0 comment=776772657374
### tuple ### route:allow any any 0.0.0.0/0 any 0.0.0.0/0 in_fvpn0!out_eth0 comment=776772657374
### tuple ### allow udp 51820 0.0.0.0/0 any 0.0.0.0/0 in comment=776772657374
### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in_wg0 comment=776772657374
### tuple ### allow any 53 0.0.0.0/0 any 0.0.0.0/0 in_wg0 comment=776772657374
### tuple ### allow any 53 ::/0 any ::/0 in_wg0 comment=776772657374
### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in comment=6d696e65
### tuple ### allow tcp 81 0.0.0.0/0 any 198.51.100.7 in
### tuple ### deny udp 51821 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### limit tcp 23 0.0.0.0/0 any 0.0.0.0/0 in
";
        let all = ufw_tuples(text);
        let of = |tagged| {
            let rules = all.iter().filter(move |(_, ours)| *ours == tagged);
            rules.map(|(r, _)| r.join(" ")).collect::<Vec<_>>()
        };
        let got = of(true);
        assert_eq!(
            got,
            [
                "route allow in on wg0",
                "route allow in on fvpn0 out on eth0",
                "allow 51820/udp",
                "allow in on wg0 to any port 443 proto tcp",
                "allow in on wg0 to any port 53",
            ]
        );
        // An admin's own, open to everybody; one for a single address opens nothing for us.
        assert_eq!(of(false), ["allow 22/tcp", "allow 80/tcp"]);
    }
}

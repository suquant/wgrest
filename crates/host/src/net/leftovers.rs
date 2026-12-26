//! What `fv` leaves behind when it is killed: two tables, the rule at preference 26190 and its
//! lines in iptables. Only what names `fvpn0` goes; another instance keeps its own.

use std::io;

use wgrest_core::code::Code;
use wgrest_core::netplan::FORESTVPN_INTERFACE as FVPN;
use wgrest_core::wire::{Fault, Kind, Step};

use super::fault;
use crate::neighbours::{output, programs};
use crate::netlink::{self, Msg, ACK, INET, INET6, ROUTE};
use crate::sys::Pass;

/// The preference of the rule that `fv` adds for app devices.
const RULE: u32 = 26190;
const DELRULE: u16 = 33;

/// `ip rule del pref 26190 iif fvpn0`, until there is none.
fn rules() -> io::Result<()> {
    for family in [INET, INET6] {
        // ponytail: four stale copies at most, as `fv` itself looks for.
        for _ in 0..4 {
            let mut header = [0; 12];
            if let Some(first) = header.first_mut() {
                *first = family;
            }
            let mut msg = Msg::new(DELRULE, ACK, &header);
            msg.attr(3, &[FVPN.as_bytes(), &[0]].concat()); // FRA_IIFNAME
            msg.attr(6, &RULE.to_ne_bytes()); // FRA_PRIORITY
            match netlink::talk(ROUTE, msg) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                // A kernel without IPv6 has no rules of it.
                Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// Whether a line of `iptables -S` is one that `fv` added for `fvpn0`.
fn theirs(words: &[&str]) -> bool {
    let fv = words
        .windows(2)
        .any(|w| matches!(w, ["--comment", c] if c.trim_matches('"').starts_with("fvpn_")));
    let ours = format!("_{FVPN}");
    fv && words.iter().any(|w| *w == FVPN || w.ends_with(&ours))
}

/// The chains where `fv` can have a line, each asked for by its name: where a program has a chain of
/// nftables' own in `ip filter`, iptables 1.8.7 (Ubuntu 22.04, Debian 11) lists no table whole.
const CHAINS: [(&str, &[&str]); 2] = [
    ("filter", &["INPUT", "FORWARD", "OUTPUT", "DOCKER-USER"]),
    ("nat", &["PREROUTING", "OUTPUT", "POSTROUTING"]),
];

fn iptables(pass: &mut Pass, program: &str) -> bool {
    let mut fine = true;
    let own = format!("FVPN_DROP_{FVPN}");
    for (table, chains) in CHAINS {
        let mut ask = |args: &[&str]| {
            let all = [&["-w", "3", "-t", table], args].concat();
            output(pass, program, &all)
        };
        for chain in chains {
            let listing = ask(&["-S", chain]).unwrap_or_default();
            for line in listing.lines() {
                let words: Vec<&str> = line.split_whitespace().collect();
                let Some(("-A", rest)) = words.split_first().map(|(a, rest)| (*a, rest)) else {
                    continue;
                };
                if theirs(rest) {
                    let mut args = vec!["-D"];
                    args.extend(rest.iter().map(|w| w.trim_matches('"')));
                    fine &= ask(&args).is_some();
                }
            }
        }
        if ask(&["-S", &own]).is_some() {
            for action in ["-F", "-X"] {
                fine &= ask(&[action, &own]).is_some();
            }
        }
    }
    fine
}

fn tables(pass: &mut Pass) -> bool {
    let mut fine = true;
    let all = output(pass, "nft", &["list", "tables"]).unwrap_or_default();
    for line in all.lines() {
        let ["table", family, name] = line.split_whitespace().collect::<Vec<_>>()[..] else {
            continue;
        };
        let stale = name == format!("fvpn_meshdrop_{FVPN}")
            || (name == "fvpn_exitnat"
                && output(pass, "nft", &["list", "table", family, name])
                    .is_some_and(|text| text.contains(&format!("\"{FVPN}\""))));
        if stale {
            fine &= output(pass, "nft", &["delete", "table", family, name]).is_some();
        }
    }
    fine
}

/// Removes them. Also for the apps' switch when it goes off.
pub fn remove() -> Result<(), Fault> {
    let mut pass = Pass::default();
    let mut fine = tables(&mut pass);
    for program in programs(false).chain(programs(true)) {
        fine &= iptables(&mut pass, program);
    }
    fine &= rules().is_ok();
    if fine {
        Ok(())
    } else {
        Err(fault(Step::Guard, Code::NotApplied, Kind::NotReady))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lines_of_fv_that_name_its_interface_are_left_overs() {
        let is = |line: &str| theirs(&line.split_whitespace().collect::<Vec<_>>());
        assert!(is(
            "DOCKER-USER -i fvpn0 -o eth0 -m comment --comment fvpn_exitnat -j ACCEPT"
        ));
        assert!(is(
            "FORWARD -m comment --comment fvpn_meshdrop -j FVPN_DROP_fvpn0"
        ));
        assert!(!is(
            "DOCKER-USER -i fvpn1 -o eth0 -m comment --comment fvpn_exitnat -j ACCEPT"
        ));
        assert!(!is("DOCKER-USER -i fvpn0 -o eth0 -j ACCEPT"));
        assert!(!is(
            "DOCKER-USER -i fvpn0 -m comment --comment mine -j ACCEPT"
        ));
    }
}

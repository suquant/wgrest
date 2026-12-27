//! What stands between this server and its devices: other firewalls, and the ports to open.

use wgrest_core::model::{Certificate, Change, Etag, OtherFirewalls, Reachable, SettingsEdit};
use wgrest_core::netplan;
use wgrest_core::tunnel::{FirewallTool, Neighbour};
use wgrest_host::net;
use wgrest_host::store_files::FileStore;

use super::{change, files, offered, Done, Here, Shell, WIREGUARD};
use std::path::Path;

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
pub(super) fn firewall_rules() -> (Vec<String>, bool) {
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

/// The other firewalls and the ports to open; `udp` is that of the network just made.
pub(super) fn outside(shell: &mut Shell, here: &Here, udp: Option<u16>) -> Done {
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

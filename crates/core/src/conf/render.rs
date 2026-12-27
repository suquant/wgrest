//! The model to the settings that its block should have. What is at its default has no line.

use super::doc::Field;
use super::read::derived_id;
use super::time;
use crate::model::{
    Access, Admin, AdminLogin, Admission, Certificate, Device, DeviceDns, DeviceKey, EngineKind,
    Exit, LanMode, Network, OtherFirewalls, Reachable, Server, ServerDns, Setup, StartedBy, Token,
    TokenKind, WhenDown,
};
use crate::tunnel::{base64_key, IpNet};

fn ours(key: &'static str, value: Option<String>) -> Field {
    Field {
        ours: true,
        key,
        value,
    }
}

fn wg(key: &'static str, value: Option<String>) -> Field {
    Field {
        ours: false,
        key,
        value,
    }
}

fn joined(nets: impl IntoIterator<Item = IpNet>) -> Option<String> {
    let all: Vec<String> = nets.into_iter().map(|n| n.to_string()).collect();
    (!all.is_empty()).then(|| all.join(", "))
}

pub(crate) fn network(net: &Network) -> Vec<Field> {
    let adopted = match net.adopted {
        StartedBy::WgQuick => "wg-quick",
        StartedBy::Nothing => "none",
    };
    vec![
        ours("Title", net.title.as_ref().map(ToString::to_string)),
        ours(
            "Engine",
            (net.engine == EngineKind::Fvpnq).then(|| "fvpnq".to_owned()),
        ),
        ours(
            "Lan",
            (net.lan == LanMode::Routed).then(|| "routed".to_owned()),
        ),
        ours("Stopped", net.stopped.then(|| "yes".to_owned())),
        ours("Adopted", Some(adopted.to_owned())),
        wg("PrivateKey", Some(base64_key(net.key.expose()))),
        wg(
            "Address",
            joined([Some(net.address4), net.address6].into_iter().flatten()),
        ),
        wg("ListenPort", Some(net.port.to_string())),
        wg("MTU", net.mtu.map(|m| m.to_string())),
    ]
}

pub(crate) fn device_key(device: &Device) -> Option<&DeviceKey> {
    match &device.admission {
        Admission::Active(key) | Admission::Paused { key, .. } | Admission::Ended { key, .. } => {
            Some(key)
        }
        Admission::Waiting(_) => None,
    }
}

fn link(setup: Setup) -> String {
    format!("{} until {}", setup.hash, time::write(setup.until))
}

pub(crate) fn device(device: &Device) -> Vec<Field> {
    let key = device_key(device);
    let (state, since, setup) = match &device.admission {
        Admission::Active(_) => (None, None, None),
        Admission::Paused { since, .. } => (Some("paused"), Some(*since), None),
        Admission::Ended { since, .. } => (Some("ended"), Some(*since), None),
        Admission::Waiting(setup) => (Some("waiting"), None, *setup),
    };
    // Written only where the public key does not say it.
    let id = key
        .and_then(|k| derived_id(&k.public).ok())
        .is_none_or(|derived| derived != device.id)
        .then(|| device.id.to_string());
    let access = match &device.access {
        Access::Everything => None,
        Access::Lan => Some("lan".to_owned()),
        Access::Custom(ranges) => joined(ranges.iter().copied()).map(|r| format!("custom {r}")),
    };
    let dns = match device.dns {
        DeviceDns::Auto => None,
        DeviceDns::Server => Some("server".to_owned()),
        DeviceDns::Address(a) => Some(a.to_string()),
    };
    let own4 = device.address4.and_then(|a| IpNet::new(a.into(), 32).ok());
    let own6 = device.address6.and_then(|a| IpNet::new(a.into(), 128).ok());
    let allowed = [own4, own6]
        .into_iter()
        .flatten()
        .chain(device.site_lan.iter().copied());
    vec![
        ours("Id", id),
        ours("Name", Some(device.name.to_string())),
        ours("Person", device.person.as_ref().map(ToString::to_string)),
        ours("Note", device.note.as_ref().map(ToString::to_string)),
        ours("Access", access),
        ours("Dns", dns),
        ours(
            "Exit",
            (device.exit != Default::default()).then(|| device.exit.to_string()),
        ),
        ours("Ends", device.ends.map(time::write)),
        ours("State", state.map(str::to_owned)),
        ours("Since", since.map(time::write)),
        ours("Setup", setup.map(link)),
        ours(
            "OldAddress",
            device
                .old_address
                .as_ref()
                .map(|o| format!("{} since {}", o.address, time::write(o.since))),
        ),
        wg("PublicKey", key.map(|k| k.public.to_string())),
        wg(
            "PresharedKey",
            key.and_then(|k| k.shared.as_ref())
                .map(|k| base64_key(k.expose())),
        ),
        wg("AllowedIPs", joined(allowed)),
        wg("Endpoint", device.endpoint.clone()),
        wg(
            "PersistentKeepalive",
            (device.keepalive != 0).then(|| device.keepalive.to_string()),
        ),
    ]
}

pub(crate) fn server(server: &Server) -> Vec<Field> {
    let default = Server::default();
    let certificate = match &server.certificate {
        Certificate::Own => None,
        Certificate::LetsEncrypt(name) => Some(format!("letsencrypt {name}")),
        Certificate::Off(name) => Some(format!("off {name}")),
        // A key of its own, below.
        Certificate::Proxy { .. } => None,
    };
    let proxy = match &server.certificate {
        Certificate::Proxy { name, from } => {
            let one = if from.addr().is_ipv4() { 32 } else { 128 };
            Some(if from.prefix() == one {
                format!("{name} {}", from.addr())
            } else {
                format!("{name} {from}")
            })
        }
        _ => None,
    };
    let switch = |on: bool, at_default: bool| {
        (on != at_default).then(|| if on { "on" } else { "off" }.to_owned())
    };
    vec![
        ours("Address", server.address.as_ref().map(ToString::to_string)),
        ours(
            "Listen",
            (server.listen != default.listen).then(|| server.listen.to_string()),
        ),
        ours("Proxy", proxy),
        ours(
            "Reachable",
            (server.reachable == Reachable::Vpn).then(|| "vpn".to_owned()),
        ),
        ours("Certificate", certificate),
        ours(
            "Dns",
            (server.dns != default.dns).then(|| match server.dns {
                ServerDns::Server => "server".to_owned(),
                ServerDns::Address(a) => a.to_string(),
            }),
        ),
        ours("IPv6", switch(server.ipv6, default.ipv6)),
        ours(
            "NewDeviceExit",
            (server.new_device_exit != default.new_device_exit)
                .then(|| server.new_device_exit.to_string()),
        ),
        ours(
            "OtherFirewalls",
            (server.other_firewalls == OtherFirewalls::Manage).then(|| "manage".to_owned()),
        ),
        ours("HideForestVPN", switch(server.hide_forestvpn, false)),
        ours("ForestVPNApps", switch(server.forestvpn_apps, false)),
        ours("SecurityNotice", switch(server.security_notice, false)),
        ours("Web", switch(server.web, true)),
        ours(
            "EngineSeq",
            (server.engine_seq != 0).then(|| server.engine_seq.to_string()),
        ),
    ]
}

pub(crate) fn admin(admin: &Admin) -> Vec<Field> {
    let (password, two_step, setup) = match &admin.login {
        AdminLogin::Invited(setup) => (None, None, Some(link(*setup))),
        AdminLogin::Preset { password, until } => (
            Some(password),
            None,
            Some(format!("preset until {}", time::write(*until))),
        ),
        AdminLogin::Active {
            password,
            two_step,
            reset,
        } => (Some(password), two_step.as_ref(), reset.map(link)),
    };
    vec![
        ours("Name", Some(admin.name.to_string())),
        ours("Password", password.map(|p| p.to_stored())),
        ours("TwoStep", two_step.map(ToString::to_string)),
        ours("Setup", setup),
    ]
}

pub(crate) fn token(token: &Token) -> Vec<Field> {
    let kind = match token.kind {
        TokenKind::All => "all",
        TokenKind::Metrics => "metrics",
    };
    vec![
        ours("Name", Some(token.name.to_string())),
        ours("Kind", Some(kind.to_owned())),
        ours("Hash", Some(token.hash.to_string())),
        ours("Made", Some(time::write(token.made))),
    ]
}

/// An exit's own settings; a provider's file holds the rest.
pub(crate) fn exit(exit: &Exit) -> Vec<Field> {
    let (name, location, when_down) = match exit {
        Exit::File {
            name, when_down, ..
        } => (Some(("Name", name.to_string())), None, when_down),
        Exit::ForestVpn {
            location,
            when_down,
        } => (None, Some(location.to_string()), when_down),
    };
    let when_down = match when_down {
        WhenDown::Block => "block",
        WhenDown::Direct => "direct",
    };
    let first = match name {
        Some((key, name)) => ours(key, Some(name)),
        None => ours("Location", location),
    };
    vec![first, ours("WhenDown", Some(when_down.to_owned()))]
}

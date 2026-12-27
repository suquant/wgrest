use super::*;
use crate::model::{
    AdminLogin, Admission, Bundle, BundleFile, Certificate, Exit, ExitId, ExitRef, Secret,
    ServerDns, State, TokenKind, WhenDown,
};

mod files;

pub(crate) const SERVER_KEY: &str = "SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTY=";

pub(crate) fn key(n: u8) -> String {
    let secret = crate::tunnel::SecretKey::new([n; 32]);
    secret.public().unwrap().to_string()
}

pub(crate) fn wg0() -> String {
    format!(
        "# a person's note\n[Interface]\n# Adopted = none\nPrivateKey = {SERVER_KEY}\n\
         Address = 10.86.12.1/24, fd4c:91e2:77a0::1/64\nListenPort = 51820\n\
         PostUp = echo never run\n"
    )
}

pub(crate) fn settings() -> String {
    "[Server]\n# Address = vpn.example.net\n# Certificate = off vpn.example.net\n\
     # Listen = [::]:8080\n\n[Token]\n# Name = ci\n# Kind = all\n\
     # Hash = 0000000000000000000000000000000000000000000000000000000000000001\n# Made = 7\n"
        .to_owned()
}

pub(crate) fn bundle(files: &[(&str, &str)]) -> Bundle {
    Bundle {
        format: Bundle::FORMAT,
        wgrest: "3.0.0".into(),
        made: 0,
        files: files
            .iter()
            .map(|(n, t)| {
                (
                    n.parse::<BundleFile>().unwrap(),
                    Secret::new((*t).to_owned()),
                )
            })
            .collect(),
        rest: Default::default(),
    }
}

fn read(wg: &str) -> (State, Vec<crate::model::BrokenFile>) {
    state(&bundle(&[
        ("wireguard/wg0.conf", wg),
        ("wgrest.conf", &settings()),
    ]))
}

#[test]
fn a_file_is_written_back_with_the_same_bytes() {
    for text in ["", "a", "[Interface]\r\nX = 1\r\n# c\r\n\r\n", &wg0()] {
        assert_eq!(parse(text).unwrap().to_string(), *text);
    }
}

#[test]
fn a_network_and_the_settings_are_read() {
    let text = format!(
        "{}\n[Peer]\n# Name = Blue laptop\n# Person = Rosa\nPublicKey = {}\n\
         AllowedIPs = 10.86.12.3/32, fd4c:91e2:77a0::3/128, 192.168.9.0/24\n\
         #~ [Peer]\n#~ # Name = Old phone\n#~ # State = paused\n#~ # Since = 5\n#~ PublicKey = {}\n\
         #~ AllowedIPs = 10.86.12.4/32\n",
        wg0(),
        key(3),
        key(4),
    );
    let (state, broken) = read(&text);
    assert_eq!(broken, []);
    let net = &state.networks[0];
    assert_eq!((net.name.as_str(), net.port), ("wg0", 51820));
    assert_eq!(net.address4.to_string(), "10.86.12.1/24");
    let [laptop, phone] = &net.devices[..] else {
        panic!("two devices")
    };
    assert_eq!(laptop.name.as_str(), "Blue laptop");
    assert_eq!(laptop.id.as_str().len(), 8);
    assert_eq!(laptop.address4, Some("10.86.12.3".parse().unwrap()));
    assert_eq!(laptop.site_lan, ["192.168.9.0/24".parse().unwrap()]);
    assert!(matches!(laptop.admission, Admission::Active(_)));
    assert!(matches!(
        phone.admission,
        Admission::Paused { since: 5, .. }
    ));
    assert_eq!(state.server.address.unwrap().as_str(), "vpn.example.net");
    assert!(matches!(state.server.certificate, Certificate::Off(_)));
    assert_eq!(state.server.listen.port(), 8080);
    assert_eq!(state.tokens[0].kind, TokenKind::All);
}

#[test]
fn every_key_of_ours_is_read() {
    let wg = format!(
        "[Interface]\n# Adopted = wg-quick\n# Title = Home\n# Engine = fvpnq\n# Lan = routed\n\
         # Stopped = yes\nPrivateKey = {SERVER_KEY}\nAddress = 10.86.12.1/24\nListenPort = 1\n\
         MTU = 1300\nTable = off\n\n#~ [Peer]\n#~ # Id = k7m2q9x4\n#~ # Name = Guest\n\
         #~ # Access = custom 10.0.0.0/8, 192.168.1.0/24\n#~ # Dns = 198.51.100.53\n\
         #~ # Exit = 7101\n#~ # Ends = 2026-12-25T14:20:00Z\n#~ # State = waiting\n\
         #~ # Setup = {hash} until 2026-12-25T14:20:00Z\n#~ # OldAddress = old.example.net:1 since 1970-01-01T00:01:00Z\n\
         #~ AllowedIPs = 10.86.12.9/32\n",
        hash = "ab".repeat(32),
    );
    let server = "[Server]\n# Reachable = vpn\n# Certificate = letsencrypt vpn.example.net\n\
        # Dns = server\n# IPv6 = off\n# NewDeviceExit = forestvpn\n# OtherFirewalls = manage\n\
        # HideForestVPN = on\n# ForestVPNApps = on\n# SecurityNotice = on\n# Web = off\n\
        # EngineSeq = 12\n\n[Admin]\n# Name = rosa\n# Password = pbkdf2-sha256$600000$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000\n\n\
        [Admin]\n# Name = june\n# Setup = preset until 2026-12-25T14:20:00Z\n\
        # Password = pbkdf2-sha256$600000$00000000000000000000000000000000$0000000000000000000000000000000000000000000000000000000000000000\n";
    let (state, broken) = state(&bundle(&[
        ("wireguard/wg0.conf", &wg),
        ("wgrest.conf", server),
        (
            "exits/forestvpn.conf",
            "[ForestVPN]\n# Location = smart\n# WhenDown = direct\n",
        ),
    ]));
    assert_eq!(broken, []);
    let net = &state.networks[0];
    assert_eq!(net.title.as_ref().unwrap().as_str(), "Home");
    assert_eq!(net.engine, crate::model::EngineKind::Fvpnq);
    assert!(net.stopped && !net.routes && net.mtu == Some(1300));
    let device = &net.devices[0];
    assert_eq!(device.id.as_str(), "k7m2q9x4");
    assert_eq!(device.ends, Some(1_798_208_400));
    assert_eq!(device.exit, ExitRef::Via("7101".parse().unwrap()));
    assert!(matches!(device.access, crate::model::Access::Custom(ref r) if r.len() == 2));
    assert!(matches!(
        device.admission,
        Admission::Waiting(Some(setup)) if setup.until == 1_798_208_400
    ));
    assert_eq!(device.old_address.as_ref().unwrap().since, 60);
    let s = &state.server;
    assert!(!s.ipv6 && !s.web && s.hide_forestvpn && s.forestvpn_apps && s.security_notice);
    assert_eq!((s.dns, s.engine_seq), (ServerDns::Server, 12));
    assert!(matches!(state.admins[0].login, AdminLogin::Active { .. }));
    assert!(matches!(
        state.admins[1].login,
        AdminLogin::Preset {
            until: 1_798_208_400,
            ..
        }
    ));
    assert!(matches!(
        state.exits[0],
        Exit::ForestVpn {
            when_down: WhenDown::Direct,
            ..
        }
    ));
    assert_eq!(state.exits[0].id(), ExitId::ForestVpn);
}

#[test]
fn a_file_without_our_line_is_not_ours() {
    let text = wg0().replace("# Adopted = none\n", "");
    assert!(!ours(&text));
    let (state, broken) = read(&text);
    assert!(state.networks.is_empty() && broken.is_empty());
}

#[test]
fn a_bad_line_breaks_the_file_and_is_named() {
    let bad_key = format!("{}[Peer]\nPublicKey = nonsense\n", wg0());
    let twice = format!(
        "{}[Peer]\nPublicKey = {k}\n[Peer]\nPublicKey = {k}\n",
        wg0(),
        k = key(3)
    );
    let no_port = wg0().replace("ListenPort = 51820\n", "");
    let zero = format!("{}[Peer]\nPublicKey = {}\n", wg0(), "A".repeat(43) + "=");
    let bad_exit = format!("{}[Peer]\n# Exit = tor\nPublicKey = {}\n", wg0(), key(3));
    // `wg-quick` reads over a NUL, so the two would read different files.
    let nul = format!("{}Pre\0Up = x\n", wg0());
    // As over the API: a wider one takes the way of the server's own traffic.
    let wide = wg0().replace("10.86.12.1/24", "10.86.12.1/7");
    let wide6 = wg0().replace("::1/64", "::1/15");
    for (text, line) in [
        (&nul, 8),
        (&wide, 5),
        (&wide6, 5),
        (&bad_key, 9),
        (&twice, 11),
        (&no_port, 0),
        (&zero, 9),
        (&bad_exit, 9),
    ] {
        let (state, broken) = read(text);
        assert!(state.networks.is_empty(), "{text}");
        let code = if text == &no_port {
            Code::PortMissing
        } else {
            Code::FileInvalid
        };
        assert_eq!((broken[0].line, broken[0].code), (line, code), "{text}");
    }
}

#[test]
fn a_found_file_is_read_with_its_commands() {
    let text = wg0().replace("# Adopted = none\n", "");
    let net = network(&"wg1".parse().unwrap(), &text).unwrap();
    assert_eq!(net.name.as_str(), "wg1");
    assert_eq!(commands(&text), ["PostUp = echo never run"]);
    let saving = text.replace("ListenPort", "SaveConfig = true\nListenPort");
    let refused = network(&"wg1".parse().unwrap(), &saving).unwrap_err();
    assert_eq!(refused.code, Code::SaveConfig);
}

#[test]
fn the_host_file_is_read_and_anything_odd_in_it_is_refused() {
    let file = host(
        "# from the host\n[Host]\n# Name = Cheap Boxes\n# Logo = /x.png\n# Support = s\n\
         # FirewallHelp = f\n# Code = c\n# ExitsAndEngines = off\n# SecurityNotice = on\n",
    )
    .unwrap();
    assert!(file.exits_and_engines_off);
    assert_eq!(file.security_notice, Some(true));
    assert_eq!(file.name.as_deref(), Some("Cheap Boxes"));
    assert_eq!(host("").unwrap(), Default::default());
    // Whatever cannot be read must not leave exits and engines on.
    for bad in [
        "[Host]\nExitsAndEngines = off\n",
        "[Host]\n# ExitsAndEngines = no\n",
        "[Host]\n#~ # ExitsAndEngines = off\n",
        "[Host]\n#[disabled] # ExitsAndEngines = off\n",
        "[Host]\n# ExitsAndEngines = off\n#[disabled] [Host] # old\n",
        "[Host]\n#[disabled] [Peer] # old\n# ExitsAndEngines = off\n",
        "[Hosts]\n# ExitsAndEngines = off\n",
        "# ExitsAndEngines = off\n",
        "# ExitsAndEngines = off\n[Host]\n# Name = x\n",
        "[Host]\n# ExitsAndEngines = off\n\n[Host]\n# Name = x\n",
        "[Host]\n# Name = x\n# [Host]\n# ExitsAndEngines = off\n",
        "nonsense",
    ] {
        assert!(host(bad).is_err(), "{bad}");
    }
}

#[test]
fn an_admin_that_was_commented_out_gives_nothing_to_the_one_above() {
    let hash = |n: &str| format!("pbkdf2-sha256$600000${}${}", n.repeat(32), n.repeat(64));
    let text = format!(
        "[Admin]\n# [2026] the first one\n# Name = rosa\n# Password = {}\n\n# [Admin]\n# Name = eve\n# Password = {}\n\
         # TwoStep = JBSWY3DPEHPK3PXP\n# Setup = {} until 2099-01-01T00:00:00Z\n",
        hash("0"),
        hash("1"),
        "ab".repeat(32)
    );
    let (state, broken) = state(&bundle(&[("wgrest.conf", &text)]));
    assert_eq!(broken, []);
    assert!(matches!(
        state.admins[0].login,
        AdminLogin::Active {
            two_step: None,
            reset: None,
            ..
        }
    ));
}

proptest::proptest! {
    #[test]
    fn parse_and_print_is_the_identity(text in "(\\PC|\r|\n|\\[Peer\\]|#~ | = )*") {
        proptest::prop_assert_eq!(parse(&text).unwrap().to_string(), text.clone());
        let _ = state(&bundle(&[("wireguard/wg0.conf", &text), ("wgrest.conf", &text)]));
        let _ = host(&text);
    }
}

#[test]
fn a_proxy_has_a_key_of_its_own_that_an_older_release_passes_over() {
    let read = |lines: &str| {
        let text = format!("[Server]\n{lines}\n");
        let bundle = bundle(&[("wgrest.conf", &text)]);
        state(&bundle)
    };
    for (words, written) in [
        ("d.example.net 172.20.0.5", "d.example.net 172.20.0.5"),
        ("d.example.net 172.20.0.5/32", "d.example.net 172.20.0.5"),
        ("d.example.net 172.20.0.0/16", "d.example.net 172.20.0.0/16"),
        ("d.example.net fd00::5/128", "d.example.net fd00::5"),
    ] {
        let (state, broken) = read(&format!("# Proxy = {words}"));
        assert_eq!(broken, [], "{words}");
        let fields = crate::conf::render::server(&state.server);
        let value = |key| fields.iter().find(|f| f.key == key).unwrap().value.clone();
        assert_eq!(value("Proxy").as_deref(), Some(written));
        // A release without proxies refuses a whole file for a certificate it does not know.
        assert_eq!(value("Certificate"), None);
    }
    assert_eq!(read("# Proxy = d.example.net 0.0.0.0/0").1.len(), 1);
    // As after a release without proxies, which leaves the line where it is.
    let both = "# Certificate = letsencrypt d.example.net\n# Proxy = p.example.net 172.20.0.5";
    let (state, broken) = read(both);
    assert_eq!(broken, []);
    let name = "d.example.net".parse().unwrap();
    assert_eq!(state.server.certificate, Certificate::LetsEncrypt(name));
}

//! A proxy on another machine or in another container: whom it is believed about.

use axum::http::{HeaderMap, HeaderValue};

use super::*;
use crate::session::via;

fn listen(certificate: Certificate) -> Listen {
    Listen {
        sockets: Vec::new(),
        names: Vec::new(),
        certificate,
        inside: Vec::new(),
        security_notice: false,
    }
}

fn behind(words: &str) -> Config {
    Config::from(&listen(Certificate::proxy(words).unwrap()))
}

#[test]
fn the_name_of_a_certificate_or_a_proxy_is_answered() {
    for certificate in [
        Certificate::LetsEncrypt("vpn.example.net".parse().unwrap()),
        Certificate::Off("vpn.example.net".parse().unwrap()),
        Certificate::proxy("vpn.example.net 172.20.0.5").unwrap(),
    ] {
        let config = Config::from(&listen(certificate));
        assert!(answers_to("vpn.example.net", &config.names), "{config:?}");
    }
}

#[test]
fn the_proxy_is_reached_over_https_like_the_own_certificate() {
    let config = behind("dash.example.net 172.20.0.5");
    assert_eq!((config.proxied, config.tls), (false, cfg!(feature = "tls")));
    let origin = |o| same_origin(o, "dash.example.net", config.proxied, true);
    assert!(origin("https://dash.example.net"));
    assert!(!origin("http://dash.example.net"));
}

/// The address that the keeper is told for a request of `peer` with these header lines.
fn told(server: &Server, peer: &str, lines: &[&str]) -> Option<String> {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append("x-forwarded-for", HeaderValue::from_str(line).unwrap());
    }
    let ip = peer.parse().unwrap();
    let peer = Peer {
        ip,
        number: 1,
        tls: true,
    };
    via(&server.app, peer, &headers).ip.map(|ip| ip.to_string())
}

#[test]
fn only_the_proxy_is_believed_and_only_what_it_added_last() {
    let server = server_with(behind("dash.example.net 172.20.0.5"));
    let told = |peer, lines: &[&str]| told(&server, peer, lines);
    let client = Some("198.51.100.7".to_owned());
    assert_eq!(told("172.20.0.5", &["6.6.6.6, 198.51.100.7"]), client);
    assert_eq!(
        told("172.20.0.5", &["6.6.6.6", "7.7.7.7, 198.51.100.7"]),
        client
    );
    assert_eq!(told("::ffff:172.20.0.5", &["198.51.100.7"]), client);
    assert_eq!(told("172.20.0.5", &[]), None);
    assert_eq!(told("172.20.0.5", &["198.51.100.7, unknown"]), None);
    for stranger in ["172.20.0.6", "127.0.0.1", "203.0.113.9"] {
        assert_eq!(told(stranger, &["10.86.12.2"]).as_deref(), Some(stranger));
    }
}

#[test]
fn a_proxy_of_ipv6() {
    let server = server_with(behind("dash.example.net fd00::5"));
    let told = |peer, lines: &[&str]| told(&server, peer, lines);
    assert_eq!(
        told("fd00::5", &["2001:db8::1"]).as_deref(),
        Some("2001:db8::1")
    );
    assert_eq!(
        told("fd00::6", &["2001:db8::1"]).as_deref(),
        Some("fd00::6")
    );
}

#[test]
fn the_proxy_has_no_cap_of_one_address() {
    let server = server_with(Config {
        tls: false,
        ..behind("dash.example.net 127.0.0.1")
    });
    let mut held: Vec<TcpStream> = (0..32)
        .map(|_| TcpStream::connect(server.at).unwrap())
        .collect();
    assert_eq!(server.get("/healthz", &[]).0, 204, "a 33rd connection");
    held.clear();
}

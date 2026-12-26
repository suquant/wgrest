//! What the namespace scripts in `tests/netns` run: the real calls of this package on the
//! machine they built. Not a test by itself; the scripts are.
//!
//! `WGREST_SCENE` is the state, one thing a line; `WGREST_CMD` what to do.

use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;

use serde_json::Value as Json;

use wgrest_core::model::{
    Access, Admission, Device, DeviceDns, DeviceKey, Exit, ExitNumber, IfName, LanMode, Network,
    OtherFirewalls, ProviderFile, ServerDns, State, WhenDown,
};
use wgrest_core::netplan::plan;
use wgrest_core::tunnel::{NetPlan, PublicKey, SecretKey};
use wgrest_core::wire::{CheckStep, Step};

use crate::net;

fn network(words: &[&str]) -> Network {
    Network {
        name: words[0].parse().unwrap(),
        title: None,
        key: SecretKey::new([7; 32]),
        port: words[3].parse().unwrap(),
        address4: words[1].parse().unwrap(),
        address6: Some(words[2].parse().unwrap()),
        mtu: None,
        engine: Default::default(),
        lan: if words.contains(&"routed") {
            LanMode::Routed
        } else {
            LanMode::Nat
        },
        stopped: false,
        adopted: Default::default(),
        routes: true,
        devices: Vec::new(),
    }
}

// `dev N EXIT [paused] [dns=A] [site=RANGE]... [at=M|bare]`, `bare` without an address of its own
fn device(words: &[&str]) -> Device {
    let n: u8 = words[0].parse().unwrap();
    let option = |key: &str| words.iter().find_map(|w| w.strip_prefix(key));
    let own = !words.contains(&"bare");
    let at = option("at=").map_or(n, |m| m.parse().unwrap());
    let key = DeviceKey {
        public: PublicKey::new([n; 32]).unwrap(),
        shared: None,
    };
    Device {
        id: format!("device{n:02}").parse().unwrap(),
        name: format!("d{n}").parse().unwrap(),
        person: None,
        note: None,
        access: Access::Everything,
        dns: option("dns=").map_or(DeviceDns::Auto, |a| DeviceDns::Address(a.parse().unwrap())),
        exit: words[1].parse().unwrap(),
        ends: None,
        address4: own.then(|| format!("10.86.12.{at}").parse().unwrap()),
        address6: own.then(|| format!("fd4c:91e2:77a0::{at:x}").parse().unwrap()),
        site_lan: words
            .iter()
            .filter_map(|w| w.strip_prefix("site="))
            .map(|r| r.parse().unwrap())
            .collect(),
        endpoint: None,
        keepalive: 0,
        old_address: None,
        admission: if words.contains(&"paused") {
            Admission::Paused { key, since: 1 }
        } else {
            Admission::Active(key)
        },
    }
}

fn scene() -> State {
    let mut state = State::default();
    state.server.ipv6 = true;
    for line in std::env::var("WGREST_SCENE").unwrap().lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.split_first() {
            Some((&"net", rest)) => state.networks.push(network(rest)),
            Some((&"dev", rest)) => state
                .networks
                .last_mut()
                .unwrap()
                .devices
                .push(device(rest)),
            Some((&"exit", ["forestvpn"])) => state.exits.push(Exit::ForestVpn {
                location: "smart".parse().unwrap(),
                when_down: WhenDown::Block,
            }),
            // `exit NUMBER NAME DNS ADDRESS...`
            Some((&"exit", [number, name, dns, addresses @ ..])) => state.exits.push(Exit::File {
                number: ExitNumber::new(number.parse().unwrap()).unwrap(),
                name: name.parse().unwrap(),
                when_down: WhenDown::Block,
                file: ProviderFile {
                    key: SecretKey::new([9; 32]),
                    addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
                    dns: dns.parse().ok(),
                    mtu: None,
                    peers: Vec::new(),
                    left_out: Vec::new(),
                },
            }),
            Some((&"apps", ["on"])) => state.server.forestvpn_apps = true,
            Some((&"manage", ["on"])) => state.server.other_firewalls = OtherFirewalls::Manage,
            Some((&"dns", [a])) => state.server.dns = ServerDns::Address(a.parse().unwrap()),
            None => {}
            _ => panic!("scene: {line}"),
        }
    }
    state
}

fn up(plan: &NetPlan) {
    for step in [
        Step::Guard,
        Step::Policy,
        Step::Link,
        Step::Address,
        Step::Routes,
        Step::OtherFirewalls,
        Step::Forwarding,
    ] {
        net::apply(plan, step).unwrap_or_else(|e| panic!("{step:?}: {e:?}"));
    }
}

fn print_steps(steps: &[CheckStep]) {
    for step in steps {
        println!("OUT {}", serde_json::to_string(step).unwrap());
    }
}

/// The interface of the kernel's route for a packet that comes in.
fn way(to: IpAddr, from: IpAddr, iif: &IfName) -> Option<String> {
    Some(crate::netlink::route_get(to, from, iif).ok()?.device)
}

/// A resolver that answers every question, at this address.
fn serve(at: &str) {
    let socket = UdpSocket::bind(at.parse::<SocketAddr>().unwrap()).unwrap();
    let mut buffer = [0; 512];
    loop {
        let (got, from) = socket.recv_from(&mut buffer).unwrap();
        if got > 2 {
            buffer[2] |= 0x80;
            let _ = socket.send_to(&buffer[..got], from);
        }
    }
}

/// Takes every connection, as the page and SSH would.
fn listen(at: &str) {
    let listener = TcpListener::bind(at.parse::<SocketAddr>().unwrap()).unwrap();
    listener.incoming().for_each(drop);
}

#[test]
#[ignore = "run by the scripts in tests/netns"]
fn drive() {
    let command = std::env::var("WGREST_CMD").unwrap();
    let words: Vec<&str> = command.split_whitespace().collect();
    match words.as_slice() {
        ["serve", at] => serve(at),
        ["listen", at] => listen(at),
        ["up"] => up(&plan(&scene(), &net::facts().unwrap())),
        ["nft"] => print!("{}", plan(&scene(), &net::facts().unwrap()).nft),
        ["clean"] => net::clean().unwrap(),
        ["fix", step] => {
            let step = serde_json::from_value(Json::String((*step).to_owned())).unwrap();
            crate::check::fix(step).unwrap();
        }
        ["arrived"] => println!("OUT {:?}", net::arrived().unwrap()),
        ["wake"] => match net::wake() {
            Ok(woken) => println!("OUT {:?}", woken.recv_timeout(Duration::from_secs(5))),
            Err(e) => println!("OUT {}", e.code),
        },
        // As the keeper calls it: facts, handshakes and routes are its own.
        ["run"] => {
            let mut last = Vec::new();
            match crate::check::run(&scene(), None, &mut |steps| last = steps) {
                Ok(()) => print_steps(&last),
                Err(e) => println!("OUT {}", e.code),
            }
        }
        ["check", device @ ..] => {
            let device = device
                .first()
                .map(|n| format!("device0{n}").parse().unwrap());
            let seen = crate::check::Seen {
                module: true,
                clock_ok: true,
                arrived: net::arrived().unwrap_or_default(),
                handshake: crate::check::handshakes(&scene()),
                way,
                patience: Duration::from_millis(700),
            };
            let mut last = Vec::new();
            crate::check::walk(
                &scene(),
                device.as_ref(),
                &net::facts().unwrap(),
                &seen,
                &mut |steps| {
                    last = steps;
                },
            );
            print_steps(&last);
        }
        _ => panic!("command: {command}"),
    }
}

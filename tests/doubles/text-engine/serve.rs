//! A stand-in for the text socket of userspace WireGuard, without any tunnel. As a real engine
//! does, it writes a device whole, so what a partial write leaves out is lost, gives a range one
//! owner and stops at the first error. The tests of the host crate take this file in as well.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};

use wgrest_core::tunnel::{IpNet, SecretKey};

const EINVAL: i32 = 22;

#[derive(Default)]
struct Device {
    /// The private key as it was sent.
    key: Option<String>,
    own: Option<String>,
    port: u16,
    obfuscation: Option<String>,
    pq_psk: Option<String>,
    peers: Vec<Peer>,
}

#[derive(Default)]
struct Peer {
    key: String,
    shared: Option<String>,
    endpoint: Option<String>,
    keepalive: u16,
    /// As `fv` has it: unless this is set it takes a device with an address for one it dials,
    /// and answers it from another port than the network's.
    stays: bool,
    ranges: Vec<IpNet>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn public(private: &str) -> Option<String> {
    let mut key = [0; 32];
    for (slot, at) in key.iter_mut().zip((0..).step_by(2)) {
        *slot = u8::from_str_radix(private.get(at..at + 2)?, 16).ok()?;
    }
    Some(hex(SecretKey::new(key).public().ok()?.bytes()))
}

impl Device {
    /// Puts the device that was being read in place of the one of its key.
    fn commit(&mut self, peer: Option<(Peer, bool)>) -> Result<(), i32> {
        let Some((peer, remove)) = peer else {
            return Ok(());
        };
        // Its own key is no device: refused, so that there is one that can be.
        if self.own.as_deref() == Some(&peer.key) {
            return Err(EINVAL);
        }
        let at = self.peers.iter().position(|p| p.key == peer.key);
        if let Some(at) = at {
            self.peers.remove(at);
        }
        if !remove {
            for other in &mut self.peers {
                other.ranges.retain(|r| !peer.ranges.contains(r));
            }
            self.peers.push(peer);
        }
        Ok(())
    }

    fn set(&mut self, lines: &[String]) -> Result<(), i32> {
        let mut peer: Option<(Peer, bool)> = None;
        for line in lines {
            let (name, value) = line.split_once('=').ok_or(EINVAL)?;
            let text = || (!value.is_empty()).then(|| value.to_owned());
            if name == "public_key" {
                self.commit(peer.take())?;
                let key = value.to_owned();
                peer = Some((
                    Peer {
                        key,
                        ..Peer::default()
                    },
                    false,
                ));
                continue;
            }
            match (&mut peer, name) {
                (None, "private_key") => {
                    self.own = Some(public(value).ok_or(EINVAL)?);
                    self.key = text();
                }
                (None, "listen_port") => self.port = value.parse().map_err(|_| EINVAL)?,
                (None, "obfuscation") => self.obfuscation = text(),
                (None, "pq_psk") => self.pq_psk = text().filter(|v| v != "off"),
                (None, "replace_peers") if value == "true" => self.peers.clear(),
                (Some((_, remove)), "remove") => *remove = value == "true",
                (Some((peer, _)), "preshared_key") => peer.shared = text(),
                (Some((peer, _)), "endpoint") => peer.endpoint = text(),
                (Some((peer, _)), "persistent_keepalive_interval") => {
                    peer.keepalive = value.parse().map_err(|_| EINVAL)?;
                }
                (Some((peer, _)), "allowed_ip") => {
                    let range: IpNet = value.parse().map_err(|_| EINVAL)?;
                    peer.ranges.push(range.network());
                }
                (Some((peer, _)), "port_rotation_interval") => peer.stays = value == "off",
                (Some(_), "replace_allowed_ips") => {}
                _ => return Err(EINVAL),
            }
        }
        self.commit(peer)
    }

    fn get(&self) -> String {
        let mut out = String::new();
        let mut line = |name: &str, value: &str| out += &format!("{name}={value}\n");
        if let (Some(key), Some(own)) = (&self.key, &self.own) {
            line("private_key", key);
            line("own_public_key", own);
        }
        if self.port != 0 {
            line("listen_port", &self.port.to_string());
        }
        line("mtu", "1420");
        if let Some(value) = &self.obfuscation {
            line("obfuscation", value);
        }
        line("rotation_ready", "false");
        if let Some(value) = &self.pq_psk {
            line("pq_psk", value);
        }
        for peer in &self.peers {
            line("public_key", &peer.key);
            if let Some(value) = &peer.shared {
                line("preshared_key", value);
            }
            if peer.keepalive != 0 {
                line("persistent_keepalive_interval", &peer.keepalive.to_string());
            }
            if let Some(value) = &peer.endpoint {
                line("endpoint", value);
            }
            if peer.stays {
                line("port_rotation_interval", "off");
            }
            for range in &peer.ranges {
                line("allowed_ip", &range.to_string());
            }
            line("rx_bytes", "0");
            line("tx_bytes", "0");
            line("rotation_state", "stable");
        }
        out
    }
}

fn answer(device: &mut Device, stream: UnixStream, seen: &mut impl FnMut(&str)) {
    let mut lines = Vec::new();
    for line in BufReader::new(&stream).lines() {
        match line {
            Ok(line) if !line.is_empty() => lines.push(line),
            _ => break,
        }
    }
    seen(&lines.join("\n"));
    let (head, rest) = match lines.split_first() {
        Some((head, rest)) => (head.as_str(), rest),
        None => return,
    };
    let (text, errno) = match head {
        "get=1" => (device.get(), 0),
        "set=1" => (String::new(), device.set(rest).err().unwrap_or(0)),
        _ => (String::new(), EINVAL),
    };
    // A client that has gone is its own business.
    let _ = (&stream).write_all(format!("{text}errno={errno}\n\n").as_bytes());
}

/// Serves one interface for ever. `seen` is given every request.
pub fn serve(listener: UnixListener, mut seen: impl FnMut(&str)) {
    let mut device = Device::default();
    for stream in listener.incoming().flatten() {
        answer(&mut device, stream, &mut seen);
    }
}

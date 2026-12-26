//! The tag an edit is based on. It is made from the object's own fields, secrets included, so
//! that the keeper and `change` agree on it and a new key is a new tag.

use serde_json::{json, Value};

use crate::model::{
    Admission, Device, DeviceKey, Exit, Network, ProviderFile, Revision, Server, Setup, StartedBy,
};
use crate::tunnel::{base64_key, SecretKey};

/// What has a tag.
#[derive(Clone, Copy, Debug)]
pub enum Tagged<'a> {
    /// The server's settings.
    Server(&'a Server),
    /// A network's own settings, without its devices.
    Network(&'a Network),
    /// A device.
    Device(&'a Device),
    /// An exit.
    Exit(&'a Exit),
}

/// Equal fields, equal tag.
pub fn etag(of: Tagged<'_>) -> Revision {
    let fields = match of {
        Tagged::Server(server) => server_fields(server),
        Tagged::Network(net) => network_fields(net),
        Tagged::Device(device) => device_fields(device),
        Tagged::Exit(exit) => exit_fields(exit),
    };
    let text = fields.to_string();
    let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    let mut etag = [0; 8];
    for (slot, byte) in etag.iter_mut().zip(digest.as_ref()) {
        *slot = *byte;
    }
    Revision(etag)
}

fn secret(key: &SecretKey) -> String {
    base64_key(key.expose())
}

fn setup(link: &Option<Setup>) -> Value {
    json!(link.map(|s| (s.hash.0, s.until)))
}

// Every struct is taken apart whole, so that a new field does not compile until it is here.

fn server_fields(server: &Server) -> Value {
    let Server {
        address,
        listen,
        reachable,
        certificate,
        dns,
        ipv6,
        new_device_exit,
        other_firewalls,
        hide_forestvpn,
        forestvpn_apps,
        security_notice,
        web,
        engine_seq,
    } = server;
    json!([
        address,
        listen,
        reachable,
        certificate,
        dns,
        ipv6,
        new_device_exit,
        other_firewalls,
        hide_forestvpn,
        forestvpn_apps,
        security_notice,
        web,
        engine_seq
    ])
}

fn network_fields(net: &Network) -> Value {
    let Network {
        name,
        title,
        key,
        port,
        address4,
        address6,
        mtu,
        engine,
        lan,
        stopped,
        adopted,
        routes,
        devices: _,
    } = net;
    json!([
        name,
        title,
        secret(key),
        port,
        address4,
        address6,
        mtu,
        engine,
        lan,
        stopped,
        *adopted == StartedBy::WgQuick,
        routes
    ])
}

fn device_fields(device: &Device) -> Value {
    let Device {
        id,
        name,
        person,
        note,
        access,
        dns,
        exit,
        ends,
        address4,
        address6,
        site_lan,
        endpoint,
        keepalive,
        old_address,
        admission,
    } = device;
    let keys = |k: &DeviceKey| json!([k.public, k.shared.as_ref().map(secret)]);
    let admission = match admission {
        Admission::Active(k) => json!(["active", keys(k)]),
        Admission::Paused { key, since } => json!(["paused", keys(key), since]),
        Admission::Ended { key, since } => json!(["ended", keys(key), since]),
        Admission::Waiting(link) => json!(["waiting", setup(link)]),
    };
    json!([
        id,
        name,
        person,
        note,
        access,
        dns,
        exit,
        ends,
        address4,
        address6,
        site_lan,
        endpoint,
        keepalive,
        old_address.as_ref().map(|o| (&o.address, o.since)),
        admission
    ])
}

fn exit_fields(exit: &Exit) -> Value {
    match exit {
        Exit::File {
            number,
            name,
            when_down,
            file,
        } => {
            let ProviderFile {
                key,
                addresses,
                dns,
                mtu,
                peers,
                // In no file, so it is gone when the state is read again.
                left_out: _,
            } = file;
            let peers: Vec<Value> = peers
                .iter()
                .map(|p| {
                    json!([
                        p.public,
                        p.shared.as_ref().map(secret),
                        p.endpoint,
                        p.allowed,
                        p.keepalive
                    ])
                })
                .collect();
            json!([
                number.get(),
                name,
                when_down,
                secret(key),
                addresses,
                dns,
                mtu,
                peers
            ])
        }
        Exit::ForestVpn {
            location,
            when_down,
        } => json!(["forestvpn", location, when_down]),
    }
}

//! The documents. None holds a private key of the server, a shared key, a password hash or a
//! provider's key.

use std::net::IpAddr;

use wgrest_core::change::{etag, mtu, Tagged};
use wgrest_core::code::{Code, Value};
use wgrest_core::conf::device_file;
use wgrest_core::model::{AdminLogin, Admission, DeviceId, Exit, Network, State};
use wgrest_core::netplan::{exit_resolver, uplink};
use wgrest_core::wire::{
    AdminDoc, AdmissionDoc, AppsFacts, ClientKind, DeviceDoc, DeviceFile, Document, ExitDoc, Facts,
    NetworkDoc, Problem, Read, ServerDoc, StateDoc, TokenDoc, WrittenObject,
};

use super::Keeper;
use crate::{forestvpn, log, metrics};

/// A device as the documents show it, with the tag that a later edit is based on.
pub(super) fn device_doc(net: &Network, id: &DeviceId) -> Option<DeviceDoc> {
    let device = net.devices.iter().find(|d| &d.id == id)?;
    let admission = match &device.admission {
        Admission::Active(k) => AdmissionDoc::Active {
            public_key: k.public,
        },
        Admission::Paused { key, since } => AdmissionDoc::Paused {
            public_key: key.public,
            since: *since,
        },
        Admission::Ended { key, since } => AdmissionDoc::Ended {
            public_key: key.public,
            since: *since,
        },
        Admission::Waiting(setup) => AdmissionDoc::Waiting {
            link_until: setup.map(|s| s.until),
        },
    };
    Some(DeviceDoc {
        id: device.id.clone(),
        etag: etag(Tagged::Device(device)),
        network: net.name.clone(),
        name: device.name.clone(),
        person: device.person.clone(),
        note: device.note.clone(),
        access: device.access.clone(),
        dns: device.dns,
        exit: device.exit,
        ends: device.ends,
        admission,
        address4: device.address4,
        address6: device.address6,
        site_lan: device.site_lan.clone(),
    })
}

pub(super) fn network_doc(net: &Network, facts: &Facts) -> Option<NetworkDoc> {
    Some(NetworkDoc {
        name: net.name.clone(),
        etag: etag(Tagged::Network(net)),
        title: net.title.clone(),
        public_key: net.key.public().ok()?,
        port: net.port,
        address4: net.address4,
        address6: net.address6,
        mtu: mtu(net, facts),
        lan: net.lan,
        engine: net.engine,
        stopped: net.stopped,
    })
}

pub(super) fn exit_doc(state: &State, exit: &Exit) -> ExitDoc {
    let (name, when_down, location, ipv6) = match exit {
        Exit::File {
            name,
            when_down,
            file,
            ..
        } => {
            let ipv6 = file.addresses.iter().any(|a| a.addr().is_ipv6());
            (Some(name.clone()), *when_down, None, ipv6)
        }
        Exit::ForestVpn {
            location,
            when_down,
        } => (None, *when_down, Some(location.clone()), true),
    };
    ExitDoc {
        id: exit.id(),
        etag: etag(Tagged::Exit(exit)),
        name,
        when_down,
        location,
        resolver: exit_resolver(state, exit),
        ipv6,
    }
}

/// An address that the internet can reach: not one of a LAN or of a provider's shared range.
fn public(address: &IpAddr) -> bool {
    matches!(address, IpAddr::V4(a) if !(a.is_private()
        || a.is_link_local()
        || a.is_loopback()
        || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64)))
}

impl Keeper {
    fn facts(&self) -> Facts {
        self.parts.machine.facts().unwrap_or_default()
    }

    pub(super) fn server_doc(&self, facts: &Facts) -> ServerDoc {
        let server = &self.want.server;
        let card = uplink(facts).and_then(|up| facts.links.iter().find(|l| l.name == up));
        let addresses = || {
            card.into_iter()
                .flat_map(|l| &l.addresses)
                .map(|a| a.addr())
        };
        let lan = addresses().next();
        let installed = std::env::current_exe()
            .and_then(|path| path.metadata()?.modified())
            .ok()
            .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        ServerDoc {
            etag: etag(Tagged::Server(server)),
            address: server.address.clone(),
            listen: server.listen.to_string(),
            reachable: server.reachable,
            certificate: server.certificate.clone(),
            served: self.web_report.certificate.clone(),
            dns: server.dns,
            ipv6: server.ipv6,
            no_ipv6: facts.no_ipv6,
            new_device_exit: server.new_device_exit,
            hide_forestvpn: server.hide_forestvpn,
            other_firewalls: server.other_firewalls,
            // Behind a router nobody here knows it, and asking somebody outside is not the
            // keeper's to do.
            leaves_from: addresses().find(public),
            lan_address: lan,
            container: facts.container,
            openwrt: facts.openwrt,
            security_notice: server.security_notice,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            installed,
            newer_version: self.web_report.newer_version.clone(),
            host: self.parts.machine.host(),
        }
    }

    fn state_doc(&self) -> StateDoc {
        let (state, facts) = (&self.want, self.facts());
        let nets = &state.networks;
        StateDoc {
            revision: self.revision(),
            server: self.server_doc(&facts),
            admins: state
                .admins
                .iter()
                .map(|a| AdminDoc {
                    name: a.name.clone(),
                    two_step: matches!(
                        a.login,
                        AdminLogin::Active {
                            two_step: Some(_),
                            ..
                        }
                    ),
                    invited: matches!(a.login, AdminLogin::Invited(_)),
                })
                .collect(),
            tokens: state
                .tokens
                .iter()
                .map(|t| TokenDoc {
                    name: t.name.clone(),
                    kind: t.kind,
                    made: t.made,
                })
                .collect(),
            networks: nets.iter().filter_map(|n| network_doc(n, &facts)).collect(),
            devices: nets
                .iter()
                .flat_map(|n| n.devices.iter().filter_map(|d| device_doc(n, &d.id)))
                .collect(),
            exits: state.exits.iter().map(|e| exit_doc(state, e)).collect(),
            apps: AppsFacts {
                possible: self.parts.machine.forestvpn().apps_possible,
                on: state.server.forestvpn_apps,
                host_name: self.parts.machine.host_name(),
            },
        }
    }

    /// The device and its network.
    pub(super) fn device(&self, id: &DeviceId) -> Option<(&Network, &wgrest_core::model::Device)> {
        self.want
            .networks
            .iter()
            .find_map(|n| Some((n, n.devices.iter().find(|d| &d.id == id)?)))
    }

    pub(super) fn file_of(&self, id: &DeviceId, kind: ClientKind) -> Option<DeviceFile> {
        let (net, device) = self.device(id)?;
        device_file(&self.want.server, net, device, kind, &self.facts())
    }

    pub(super) fn document(&mut self, what: &Read) -> Result<Document, Problem> {
        let not_found = || Problem::from(Code::NotFound);
        Ok(match what {
            Read::State => Document::State(Box::new(self.state_doc())),
            Read::Live => Document::Live(Box::new(self.live())),
            Read::NetworkFile(name) => {
                Document::NetworkFile(Self::hidden(&self.loaded.raw, name).ok_or_else(not_found)?)
            }
            Read::Files => {
                self.look_at_files();
                let found = self.files.found.iter();
                Document::Files(found.map(|f| self.found_doc(f)).collect())
            }
            Read::File(name) => {
                self.look_at_files();
                let found = self.files.get(name).ok_or_else(not_found)?;
                Document::File(Box::new(self.found_doc(found)))
            }
            Read::Log => Document::Log(log::read(&self.parts.log)?),
            Read::Traffic(id) => {
                let (_, device) = self.device(id).ok_or_else(not_found)?;
                Document::Traffic(self.hours(&device.admission))
            }
            Read::DeviceFile { device, client } => {
                if self.want.server.address.is_none() {
                    return Err(Code::AddressNeeded.into());
                }
                Document::DeviceFile(self.file_of(device, *client).ok_or_else(not_found)?)
            }
            Read::Engine => Document::Engine(self.parts.machine.engine_facts()?),
            Read::Report => Document::Report(self.report()),
            // Asked of the engine by the message itself; there is nothing to watch.
            Read::Locations => return Err(Code::NotReady.into()),
        })
    }

    pub(super) fn metrics(&mut self) -> String {
        metrics::text(&self.live())
    }

    /// The notes of a written exit, from the exit as it was made: what was read back from the
    /// files no longer holds the lines that were left out.
    pub(super) fn notes_as_made(object: &mut Option<WrittenObject>, made: &[Exit]) {
        if let Some(WrittenObject::Exit { exit, notes }) = object {
            let made = made.iter().find(|e| e.id() == exit.id);
            *notes = made.map(Self::exit_notes).unwrap_or_default();
        }
    }

    /// What a provider's file had that was left out.
    pub(super) fn exit_notes(exit: &Exit) -> Vec<Problem> {
        let Exit::File { file, .. } = exit else {
            return Vec::new();
        };
        if file.left_out.is_empty() {
            return Vec::new();
        }
        let mut problem = Problem::from(Code::ExitFileHooks);
        let commands = Value::Text(file.left_out.join(", "));
        problem.values.insert("commands".to_owned(), commands);
        vec![problem]
    }

    pub(super) fn apps_possible(arch: &str, openwrt: bool, host_off: bool) -> bool {
        forestvpn::apps_possible(arch, openwrt, host_off)
    }
}

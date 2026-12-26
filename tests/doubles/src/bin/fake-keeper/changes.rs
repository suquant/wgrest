//! The changes: plain edits of the documents. No rule of the real keeper is here beyond the
//! refusals a screen has to show.

use std::net::{Ipv4Addr, Ipv6Addr};

use wgrest_core::code::Code;
use wgrest_core::conf::derived_id;
use wgrest_core::model::*;
use wgrest_core::tunnel::{IpNet, PublicKey, SecretKey};
use wgrest_core::wire::*;

use crate::fake::*;

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn key_of(admission: &AdmissionDoc) -> Option<PublicKey> {
    match admission {
        AdmissionDoc::Active { public_key }
        | AdmissionDoc::Paused { public_key, .. }
        | AdmissionDoc::Ended { public_key, .. } => Some(*public_key),
        AdmissionDoc::Waiting { .. } => None,
    }
}

fn fresh(etag: Etag, now: Revision) -> Result<(), Answer> {
    match etag {
        Etag::Is(seen) if seen != now => Err(error(Code::ChangedMeanwhile)),
        _ => Ok(()),
    }
}

impl Fake {
    pub(crate) fn written(&mut self, changed: bool, object: Option<WrittenObject>) -> Answer {
        if changed {
            self.writes += 1;
            self.state.revision = Revision(self.writes.to_be_bytes());
            self.live.revision = self.state.revision;
        }
        Answer::Written(Box::new(Written {
            revision: self.state.revision,
            confirm: self.pending.as_ref().map(|p| p.confirm),
            faults: Vec::new(),
            object,
        }))
    }

    /// The tag of what is being written now.
    fn tag(&self) -> Revision {
        Revision((self.writes + 1).to_be_bytes())
    }

    pub(crate) fn note(
        &mut self,
        action: LogAction,
        device: Option<DeviceId>,
        subject: Option<String>,
    ) {
        self.log.push(LogEntry {
            at: AT,
            admin: "admin".to_owned(),
            action,
            device,
            subject,
        });
    }

    /// Keeps what was there, to go back to if nobody confirms.
    pub(crate) fn hold(&mut self, connection: u64) {
        let confirm = Confirm {
            id: self.writes,
            until: AT + self.confirm_seconds,
        };
        self.pending = Some(Pending {
            confirm,
            connection,
            state: self.state.clone(),
            live: self.live.clone(),
        });
        self.live.confirm = Some(confirm);
    }

    pub(crate) fn at(&self, id: &DeviceId) -> Result<usize, Answer> {
        let found = self.state.devices.iter().position(|d| &d.id == id);
        found.ok_or_else(|| error(Code::NotFound))
    }

    pub(crate) fn network(&self, name: &IfName) -> Result<usize, Answer> {
        let found = self.state.networks.iter().position(|n| &n.name == name);
        found.ok_or_else(|| error(Code::NotFound))
    }

    /// A device's file with the gap for its key; none while it has no key.
    pub(crate) fn file(&self, device: &DeviceDoc) -> Option<Secret> {
        key_of(&device.admission)?;
        let net = self
            .state
            .networks
            .iter()
            .find(|n| n.name == device.network)?;
        let (four, six) = (device.address4?, device.address6?);
        Some(Secret::new(format!(
            "[Interface]\nPrivateKey = {KEY_GAP}\nAddress = {four}/32, {six}/128\n\
             DNS = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\n\
             Endpoint = vpn.example.net:{}\n",
            net.address4.addr(),
            net.public_key,
            net.port,
        )))
    }

    /// The answer that shows a device, with a new link if it waits for one.
    fn device(&mut self, at: usize, new_code_needed: bool, give: bool) -> Answer {
        let Some(mut device) = self.state.devices.get(at).cloned() else {
            return error(Code::NotFound);
        };
        let mut link = None;
        if give && key_of(&device.admission).is_none() {
            let code = format!("fake-link-{}", self.writes);
            self.links
                .retain(|_, l| !matches!(l, Link::Device(id) if *id == device.id));
            self.links
                .insert(code.clone(), Link::Device(device.id.clone()));
            link = Some(Secret::new(code));
            device.admission = AdmissionDoc::Waiting {
                link_until: Some(u64::from(u32::MAX)),
            };
            if let Some(stored) = self.state.devices.get_mut(at) {
                stored.admission = device.admission;
            }
        }
        let file = give.then(|| self.file(&device)).flatten();
        let object = WrittenObject::Device {
            device: Box::new(device),
            file,
            link,
            new_code_needed,
        };
        self.written(true, Some(object))
    }

    pub(crate) fn key_taken(&self, key: PublicKey) -> bool {
        self.state
            .devices
            .iter()
            .any(|d| key_of(&d.admission) == Some(key))
    }

    fn name_taken(&self, name: &Name, person: Option<&Name>, but: Option<&DeviceId>) -> bool {
        let text = |p: Option<&Name>| p.map_or("", |p| p.as_str()).to_owned();
        self.state.devices.iter().any(|d| {
            Some(&d.id) != but
                && same(d.name.as_str(), name.as_str())
                && same(&text(d.person.as_ref()), &text(person))
        })
    }

    /// The first free address of a network, from .2 on.
    fn free_address(&self, net: &NetworkDoc) -> Option<(Ipv4Addr, Ipv6Addr)> {
        let std::net::IpAddr::V4(first) = net.address4.addr() else {
            return None;
        };
        let [a, b, c, _] = first.octets();
        let four = (2..255)
            .map(|host| Ipv4Addr::new(a, b, c, host))
            .find(|four| !self.state.devices.iter().any(|d| d.address4 == Some(*four)))?;
        let std::net::IpAddr::V6(six) = net.address6?.addr() else {
            return None;
        };
        let six = (u128::from(six) & !0xffff) | u128::from(four.octets()[3]);
        Some((four, six.into()))
    }

    fn add_device(&mut self, new: NewDevice) -> Answer {
        if self.state.networks.is_empty() {
            return error(Code::NoNetwork);
        }
        if self.state.server.address.is_none() {
            return error(Code::AddressNeeded);
        }
        if self.name_taken(&new.name, new.person.as_ref(), None) {
            return field(Code::NameTaken, "name");
        }
        let key = match new.key {
            KeyOrLink::Key(key) => Some(key),
            KeyOrLink::Link => None,
        };
        if key.is_some_and(|k| self.key_taken(k)) {
            return field(Code::KeyInvalid, "public_key");
        }
        let net = self
            .state
            .networks
            .iter()
            .find(|n| new.network.as_ref().is_none_or(|name| &n.name == name));
        let Some(net) = net.cloned() else {
            return field(Code::NotFound, "network");
        };
        let Some((four, six)) = self.free_address(&net) else {
            return field(Code::RangeFull, "network");
        };
        let id = match key.map(|k| derived_id(&k)) {
            Some(Ok(id)) => id,
            _ => format!("wait{:04}", self.writes % 10_000).parse().unwrap(),
        };
        let admission = match key {
            Some(public_key) => AdmissionDoc::Active { public_key },
            None => AdmissionDoc::Waiting { link_until: None },
        };
        self.state.devices.push(DeviceDoc {
            id: id.clone(),
            etag: self.tag(),
            network: net.name,
            name: new.name,
            person: new.person,
            note: new.note,
            access: new.access,
            dns: new.dns,
            exit: new.exit.unwrap_or(self.state.server.new_device_exit),
            ends: new.ends,
            admission,
            address4: Some(four),
            address6: Some(six),
            site_lan: new.site_lan,
        });
        let live = LiveDevice {
            state: DeviceState::NeverConnected,
            handshake: None,
            from: None,
            down: 0,
            up: 0,
            day: 0,
            quantum: false,
        };
        self.live.devices.insert(id.clone(), live);
        self.note(LogAction::DeviceAdded, Some(id), None);
        self.device(self.state.devices.len() - 1, false, true)
    }

    fn edit_device(
        &mut self,
        id: DeviceId,
        etag: Etag,
        edit: DeviceEdit,
    ) -> Result<Answer, Answer> {
        let at = self.at(&id)?;
        let mut device = self.state.devices[at].clone();
        fresh(etag, device.etag)?;
        if let Some(ip) = edit.address {
            let others = self.state.devices.iter().filter(|d| d.id != id);
            if others.into_iter().any(|d| d.address4 == Some(ip)) {
                return Err(field(Code::AddressTaken, "address"));
            }
        }
        let new_code_needed = edit.address.is_some() || edit.access.is_some();
        device.address4 = edit.address.or(device.address4);
        device.name = edit.name.unwrap_or(device.name);
        device.person = edit.person.unwrap_or(device.person);
        if self.name_taken(&device.name, device.person.as_ref(), Some(&id)) {
            return Err(field(Code::NameTaken, "name"));
        }
        device.note = edit.note.unwrap_or(device.note);
        device.access = edit.access.unwrap_or(device.access);
        device.dns = edit.dns.unwrap_or(device.dns);
        device.exit = edit.exit.unwrap_or(device.exit);
        device.ends = edit.ends.unwrap_or(device.ends);
        device.site_lan = edit.site_lan.unwrap_or(device.site_lan);
        device.etag = self.tag();
        self.state.devices[at] = device;
        self.note(LogAction::DeviceEdited, Some(id), None);
        Ok(self.device(at, new_code_needed, false))
    }

    /// Pause, resume or remove one device or a person's.
    fn each(&mut self, who: &Who, what: LogAction) -> Answer {
        let meant = |d: &DeviceDoc| match who {
            Who::Device(id) => &d.id == id,
            Who::Person(name) => d.person.as_ref().is_some_and(|p| same(p.as_str(), name)),
        };
        let ids: Vec<DeviceId> = self
            .state
            .devices
            .iter()
            .filter(|d| meant(d))
            .map(|d| d.id.clone())
            .collect();
        if ids.is_empty() {
            return error(Code::NotFound);
        }
        let tag = self.tag();
        for id in ids {
            if what == LogAction::DeviceRemoved {
                self.state.devices.retain(|d| d.id != id);
                self.live.devices.remove(&id);
            } else if let Ok(at) = self.at(&id) {
                let device = &mut self.state.devices[at];
                device.etag = tag;
                let pause = what == LogAction::DevicePaused;
                if let Some(public_key) = key_of(&device.admission) {
                    device.admission = if pause {
                        AdmissionDoc::Paused {
                            public_key,
                            since: AT,
                        }
                    } else {
                        AdmissionDoc::Active { public_key }
                    };
                }
                if let Some(live) = self.live.devices.get_mut(&id) {
                    live.state = if pause {
                        DeviceState::Paused
                    } else {
                        DeviceState::NeverConnected
                    };
                }
            }
            self.note(what, Some(id), None);
        }
        self.written(true, None)
    }

    fn replace(&mut self, id: DeviceId, key: Option<PublicKey>) -> Result<Answer, Answer> {
        let at = self.at(&id)?;
        if key.is_some_and(|k| self.key_taken(k)) {
            return Err(field(Code::KeyInvalid, "public_key"));
        }
        self.state.devices[at].etag = self.tag();
        self.state.devices[at].admission = match key {
            Some(public_key) => AdmissionDoc::Active { public_key },
            None => AdmissionDoc::Waiting { link_until: None },
        };
        self.note(LogAction::DeviceReplaced, Some(id), None);
        Ok(self.device(at, false, true))
    }

    fn new_link(&mut self, id: DeviceId, open: bool) -> Result<Answer, Answer> {
        let at = self.at(&id)?;
        if key_of(&self.state.devices[at].admission).is_some() {
            return Err(error(Code::LinkGone));
        }
        self.note(LogAction::LinkChanged, Some(id.clone()), None);
        if open {
            return Ok(self.device(at, false, true));
        }
        self.links
            .retain(|_, l| !matches!(l, Link::Device(of) if *of == id));
        self.state.devices[at].admission = AdmissionDoc::Waiting { link_until: None };
        Ok(self.written(true, None))
    }

    fn port_free(&self, port: u16, but: Option<&IfName>) -> Result<(), Answer> {
        if port == 0 {
            return Err(field(Code::PortInvalid, "port"));
        }
        let mut others = self.state.networks.iter().filter(|n| Some(&n.name) != but);
        if others.any(|n| n.port == port) {
            return Err(field(Code::PortTaken, "port"));
        }
        Ok(())
    }

    pub(crate) fn add_network(&mut self, name: IfName, new: NewNetwork) -> Result<Answer, Answer> {
        let number = self.state.networks.len() as u8;
        let port = new.port.unwrap_or(51820 + u16::from(number));
        self.port_free(port, None)?;
        let range = |addr: std::net::IpAddr, len| IpNet::new(addr, len).unwrap();
        let network = NetworkDoc {
            name: name.clone(),
            etag: self.tag(),
            title: new.title,
            public_key: SecretKey::new([number + 7; 32]).public().unwrap(),
            port,
            address4: new
                .range
                .unwrap_or_else(|| range(Ipv4Addr::new(10, 86, 12 + number, 1).into(), 24)),
            address6: Some(range(
                Ipv6Addr::new(0xfd4c, 0x91e2, 0x77a0, u16::from(number), 0, 0, 0, 1).into(),
                64,
            )),
            mtu: new.mtu.unwrap_or(1416),
            lan: new.lan,
            engine: new.engine,
            stopped: false,
        };
        self.state.networks.push(network.clone());
        self.note(LogAction::NetworkChanged, None, Some(name.to_string()));
        Ok(self.written(true, Some(WrittenObject::Network(Box::new(network)))))
    }

    fn edit_network(
        &mut self,
        name: IfName,
        etag: Etag,
        edit: NetworkEdit,
        confirm: Option<u64>,
    ) -> Result<Answer, Answer> {
        let at = self.network(&name)?;
        let mut net = self.state.networks[at].clone();
        fresh(etag, net.etag)?;
        let moved = edit.port.is_some_and(|p| p != net.port);
        if let Some(port) = edit.port {
            self.port_free(port, Some(&name))?;
        }
        if let (true, Some(connection)) = (moved, confirm) {
            self.hold(connection);
        }
        net.title = edit.title.unwrap_or(net.title);
        net.port = edit.port.unwrap_or(net.port);
        net.address4 = edit.range.unwrap_or(net.address4);
        net.mtu = edit.mtu.map_or(net.mtu, |m| m.unwrap_or(1416));
        net.lan = edit.lan.unwrap_or(net.lan);
        net.engine = edit.engine.unwrap_or(net.engine);
        net.etag = self.tag();
        self.state.networks[at] = net.clone();
        self.note(LogAction::NetworkChanged, None, Some(name.to_string()));
        Ok(self.written(true, Some(WrittenObject::Network(Box::new(net)))))
    }

    fn stop(&mut self, name: IfName, stopped: bool) -> Result<Answer, Answer> {
        let at = self.network(&name)?;
        self.state.networks[at].stopped = stopped;
        self.state.networks[at].etag = self.tag();
        self.note(LogAction::NetworkChanged, None, Some(name.to_string()));
        Ok(self.written(true, None))
    }

    /// What the machine and the account allow of a ForestVPN switch that is being turned on.
    fn forestvpn_refusal(&self, spend_connection: bool) -> Option<Code> {
        let exit = self.state.exits.iter().any(|e| e.id == ExitId::ForestVpn);
        [
            (!self.has("engine"), Code::EngineMissing),
            (
                self.has("free") && !exit && !spend_connection,
                Code::FreeConnectionCost,
            ),
        ]
        .into_iter()
        .find_map(|(yes, code)| yes.then_some(code))
    }

    /// The switch for the ForestVPN apps, with the refusals in their order.
    fn apps(&mut self, on: bool, spend_connection: bool) -> Answer {
        if on {
            let refusal = [
                (self.has("host_off"), Code::TurnedOffByHost),
                (self.has("openwrt"), Code::PackageOwnsRouting),
                (!self.has("apps_possible"), Code::EngineUnavailable),
                (!self.has("engine"), Code::EngineMissing),
                (!self.has("linked"), Code::LinkNeeded),
            ]
            .into_iter()
            .find_map(|(yes, code)| yes.then_some(code))
            .or_else(|| self.forestvpn_refusal(spend_connection));
            if let Some(code) = refusal {
                return error(code);
            }
        }
        let changed = on != self.state.apps.on;
        if changed {
            self.switch(on);
        }
        let apps = self.live.apps.clone();
        self.written(changed, Some(WrittenObject::Apps(apps)))
    }

    /// Exactly these devices use the exit from now on.
    pub(crate) fn move_to(&mut self, id: ExitId, devices: &[DeviceId]) {
        for device in &mut self.state.devices {
            if devices.contains(&device.id) {
                device.exit = ExitRef::Via(id);
            } else if device.exit == ExitRef::Via(id) {
                device.exit = ExitRef::Direct;
            }
        }
    }

    fn exit_written(&mut self, exit: ExitDoc) -> Answer {
        self.note(LogAction::ExitChanged, None, Some(exit.id.to_string()));
        let notes = Vec::new();
        self.written(true, Some(WrittenObject::Exit { exit, notes }))
    }

    fn add_exit(&mut self, new: NewExit) -> Result<Answer, Answer> {
        let (id, name, when_down, location, devices) = match new {
            NewExit::File(new) => {
                if !new.file.expose().contains("[Interface]") {
                    return Err(field(Code::ExitFileInvalid, "file"));
                }
                let number = (7101..=7999)
                    .filter_map(|n| ExitNumber::new(n).ok())
                    .find(|n| self.state.exits.iter().all(|e| e.id != ExitId::File(*n)))
                    .ok_or_else(|| error(Code::RangeFull))?;
                let id = ExitId::File(number);
                (id, Some(new.name), new.when_down, None, new.devices)
            }
            NewExit::ForestVpn(new) => {
                if let Some(code) = self.forestvpn_refusal(new.spend_connection) {
                    return Err(error(code));
                }
                self.state.exits.retain(|e| e.id != ExitId::ForestVpn);
                let location = Some(new.location);
                (
                    ExitId::ForestVpn,
                    None,
                    new.when_down,
                    location,
                    new.devices,
                )
            }
        };
        let exit = ExitDoc {
            id,
            etag: self.tag(),
            name,
            when_down,
            location,
            resolver: Ipv4Addr::new(100, 64, 0, 53),
            ipv6: true,
        };
        self.state.exits.push(exit.clone());
        self.live.exits.insert(id, ExitState::Connecting);
        self.move_to(id, &devices);
        Ok(self.exit_written(exit))
    }

    fn edit_exit(&mut self, id: ExitId, etag: Etag, edit: ExitEdit) -> Result<Answer, Answer> {
        let at = self.state.exits.iter().position(|e| e.id == id);
        let at = at.ok_or_else(|| error(Code::NotFound))?;
        let mut exit = self.state.exits[at].clone();
        fresh(etag, exit.etag)?;
        exit.name = edit.name.or(exit.name);
        exit.when_down = edit.when_down.unwrap_or(exit.when_down);
        exit.location = edit.location.or(exit.location);
        exit.etag = self.tag();
        self.state.exits[at] = exit.clone();
        if let Some(devices) = edit.devices {
            self.move_to(id, &devices);
        }
        Ok(self.exit_written(exit))
    }

    fn remove_exit(&mut self, id: ExitId) -> Answer {
        if self.state.exits.iter().all(|e| e.id != id) {
            return error(Code::NotFound);
        }
        self.move_to(id, &[]);
        self.state.exits.retain(|e| e.id != id);
        self.live.exits.remove(&id);
        self.note(LogAction::ExitChanged, None, Some(id.to_string()));
        self.written(true, None)
    }

    fn edit_settings(&mut self, etag: Etag, edit: SettingsEdit) -> Result<Answer, Answer> {
        let tag = self.tag();
        let server = &mut self.state.server;
        fresh(etag, server.etag)?;
        server.address = edit.address.or(server.address.take());
        if let Some(listen) = edit.listen {
            server.listen = listen.to_string();
        }
        server.reachable = edit.reachable.unwrap_or(server.reachable);
        if let Some(certificate) = edit.certificate {
            server.certificate = certificate;
        }
        server.dns = edit.dns.unwrap_or(server.dns);
        server.ipv6 = edit.ipv6.unwrap_or(server.ipv6);
        server.new_device_exit = edit.new_device_exit.unwrap_or(server.new_device_exit);
        server.hide_forestvpn = edit.hide_forestvpn.unwrap_or(server.hide_forestvpn);
        server.security_notice = edit.security_notice.unwrap_or(server.security_notice);
        server.other_firewalls = edit.other_firewalls.unwrap_or(server.other_firewalls);
        server.etag = tag;
        let server = Box::new(server.clone());
        self.note(LogAction::SettingsChanged, None, None);
        Ok(self.written(true, Some(WrittenObject::Server(server))))
    }

    pub(crate) fn admin(&self, name: &str) -> Result<usize, Answer> {
        let admins = &self.state.admins;
        let found = admins.iter().position(|a| same(a.name.as_str(), name));
        found.ok_or_else(|| error(Code::NotFound))
    }

    /// A link for an admin, shown once.
    pub(crate) fn admin_link(&mut self, name: Name, link: Link) -> Answer {
        let code = format!("fake-link-{}", self.writes);
        self.links.insert(code.clone(), link);
        self.note(LogAction::AdminChanged, None, Some(name.to_string()));
        let link = Secret::new(code);
        self.written(true, Some(WrittenObject::Admin { name, link }))
    }

    pub(crate) fn change(&mut self, ask: ChangeAsk, connection: u64) -> Result<Answer, Answer> {
        let confirm = (!ask.confirm_now).then_some(connection);
        Ok(match ask.change {
            Change::AddDevice(new) => self.add_device(new),
            Change::EditDevice { id, etag, edit } => self.edit_device(id, etag, edit)?,
            Change::Pause(who) => self.each(&who, LogAction::DevicePaused),
            Change::Resume(who) => self.each(&who, LogAction::DeviceResumed),
            Change::Remove(who) => self.each(&who, LogAction::DeviceRemoved),
            Change::Replace { id, key } => match key {
                KeyOrLink::Key(key) => self.replace(id, Some(key))?,
                KeyOrLink::Link => self.replace(id, None)?,
            },
            Change::NewLink(id) => self.new_link(id, true)?,
            Change::CancelLink(id) => self.new_link(id, false)?,
            Change::AddNetwork(new) => {
                let name = (0..)
                    .map(|n| format!("wg{n}").parse::<IfName>().unwrap())
                    .find(|name| {
                        self.network(name).is_err() && self.found.iter().all(|f| &f.file != name)
                    })
                    .unwrap();
                self.add_network(name, new)?
            }
            Change::EditNetwork { name, etag, edit } => {
                self.edit_network(name, etag, edit, confirm)?
            }
            Change::RemoveNetwork(name) => {
                self.network(&name)?;
                self.state.devices.retain(|d| d.network != name);
                let devices = &self.state.devices;
                self.live
                    .devices
                    .retain(|id, _| devices.iter().any(|d| &d.id == id));
                self.state.networks.retain(|n| n.name != name);
                self.note(LogAction::NetworkChanged, None, Some(name.to_string()));
                self.written(true, None)
            }
            Change::Stop(name) => self.stop(name, true)?,
            Change::Start(name) => self.stop(name, false)?,
            Change::AddExit(new) => self.add_exit(new)?,
            Change::EditExit { id, etag, edit } => self.edit_exit(id, etag, edit)?,
            Change::RemoveExit(id) => self.remove_exit(id),
            Change::ForestVpnApps {
                on,
                spend_connection,
            } => self.apps(on, spend_connection),
            Change::EditSettings { etag, edit } => self.edit_settings(etag, edit)?,
            Change::AddAdmin(new) => {
                if self.admin(new.name.as_str()).is_ok() {
                    return Err(field(Code::NameTaken, "name"));
                }
                self.state.admins.push(AdminDoc {
                    name: new.name.clone(),
                    two_step: false,
                    invited: true,
                });
                let link = Link::Welcome(Some(new.name.to_string()));
                self.admin_link(new.name, link)
            }
            Change::RemoveAdmin(name) => {
                let at = self.admin(&name)?;
                if self.state.admins.len() == 1 {
                    return Err(error(Code::LastAdmin));
                }
                self.state.admins.remove(at);
                self.note(LogAction::AdminChanged, None, Some(name));
                self.written(true, None)
            }
            Change::AddToken(new) => {
                if self.state.tokens.iter().any(|t| t.name == new.name) {
                    return Err(field(Code::NameTaken, "name"));
                }
                self.state.tokens.push(TokenDoc {
                    name: new.name.clone(),
                    kind: new.kind,
                    made: AT,
                });
                self.note(LogAction::TokenChanged, None, Some(new.name.to_string()));
                let token = Secret::new(format!("wgr_fake-new-{}", self.writes));
                let name = new.name;
                self.written(true, Some(WrittenObject::Token { name, token }))
            }
            Change::RemoveToken(name) => {
                let before = self.state.tokens.len();
                self.state.tokens.retain(|t| t.name.as_str() != name);
                if self.state.tokens.len() == before {
                    return Err(error(Code::NotFound));
                }
                self.note(LogAction::TokenChanged, None, Some(name));
                self.written(true, None)
            }
            // No message can carry these.
            _ => error(Code::BadRequest),
        })
    }
}

//! Every ask that is not a change: links, logins, files, the check, backup and ForestVPN.

use wgrest_core::code::Code;
use wgrest_core::model::{ExitId, IfName, NewNetwork, Secret};
use wgrest_core::wire::*;

use crate::fake::*;

/// The text of a sealed backup; a restore takes this and nothing else.
const BACKUP: &str = "fake-backup";

impl Fake {
    /// Adopt, apply or undo: the found file is decided and its network is the answer.
    fn decide(&mut self, file: IfName, ours: bool) -> Answer {
        self.found.retain(|f| f.file != file);
        self.live.changed.retain(|c| c.file != file);
        let network = match self.network(&file) {
            Ok(at) => self.state.networks[at].clone(),
            Err(missing) if ours => return missing,
            Err(_) => match self.add_network(file.clone(), NewNetwork::default()) {
                Ok(written) => return written,
                Err(refused) => return refused,
            },
        };
        self.note(LogAction::FileDecided, None, Some(file.to_string()));
        self.written(true, Some(WrittenObject::Network(Box::new(network))))
    }

    fn found(&self, file: &IfName) -> Result<&FoundDoc, Answer> {
        let found = self.found.iter().find(|f| &f.file == file);
        found.ok_or_else(|| error(Code::NotFound))
    }

    fn link(&self, code: &Secret) -> Result<Link, Answer> {
        let found = self.links.get(code.expose()).cloned();
        found.ok_or_else(|| error(Code::LinkGone))
    }

    fn set_two_step(&mut self, on: bool, code: &Secret) -> Answer {
        if code.expose() != TWO_STEP {
            return field(Code::CodeWrong, "code");
        }
        if let Some(admin) = self.state.admins.first_mut() {
            admin.two_step = on;
        }
        self.written(true, None);
        Answer::Done
    }

    /// What passed the login: every ask that needs more than a look at the documents.
    pub fn act(&mut self, act: Do, https: bool, connection: u64) -> Answer {
        self.try_act(act, https, connection)
            .unwrap_or_else(|refused| refused)
    }

    fn try_act(&mut self, act: Do, https: bool, connection: u64) -> Result<Answer, Answer> {
        Ok(match act {
            Do::Hello => Answer::Hello(Hello {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                build: "fake".to_owned(),
                max_line: MAX_LINE as u64,
                certificate: self.state.server.certificate.clone(),
            }),
            Do::Login(login) => {
                let known = self.admin(&login.name).is_ok() && !self.has("preset_used");
                if !known || login.password.expose() != PASSWORD {
                    return Err(error(Code::LoginWrong));
                }
                if self.machine.remove("preset") {
                    self.machine.insert("preset_used".to_owned());
                    let code = "fake-preset".to_owned();
                    self.links
                        .insert(code.clone(), Link::Welcome(Some(login.name)));
                    return Ok(Answer::Choose(Secret::new(code)));
                }
                self.session_doc()
            }
            Do::Page(page) => Answer::Page(page.cookie.expose() == "fake-cookie"),
            Do::LinkOpen(ask) => {
                let (kind, name) = match self.link(&ask.code)? {
                    Link::Device(id) => {
                        let at = self.at(&id)?;
                        let name = self.state.devices[at].name.to_string();
                        (LinkKind::Device, Some(name))
                    }
                    Link::Welcome(name) => (LinkKind::Welcome, name),
                    Link::Password(name) => (LinkKind::Password, Some(name)),
                };
                let until = u64::from(u32::MAX);
                Answer::Link(LinkInfo { kind, name, until })
            }
            Do::LinkUse(ask) => {
                let Link::Device(id) = self.link(&ask.code)? else {
                    return Err(error(Code::LinkGone));
                };
                if self.key_taken(ask.public_key) {
                    return Err(field(Code::KeyInvalid, "public_key"));
                }
                let at = self.at(&id)?;
                self.state.devices[at].admission = AdmissionDoc::Active {
                    public_key: ask.public_key,
                };
                let file = self.file(&self.state.devices[at]);
                let file = file.ok_or_else(|| error(Code::NotFound))?;
                self.links.remove(ask.code.expose());
                let watch = format!("fake-watch-{id}");
                self.watched.insert(watch.clone(), (id.clone(), false));
                self.note(LogAction::LinkUsed, Some(id), None);
                self.written(true, None);
                Answer::LinkUsed(LinkUsed {
                    file: DeviceFile { file },
                    watch: Secret::new(watch),
                })
            }
            Do::LinkWatch(ask) => {
                let gone = || error(Code::LinkGone);
                let (id, looked) = self.watched.get_mut(ask.watch.expose()).ok_or_else(gone)?;
                if !std::mem::replace(looked, true) {
                    return Ok(Answer::LinkState(LinkState::Waiting));
                }
                if let Some(live) = self.live.devices.get_mut(id) {
                    live.state = DeviceState::Online;
                    live.handshake = Some(AT);
                }
                Answer::LinkState(LinkState::Online)
            }
            Do::Welcome(ask) => {
                let link = self.link(&ask.code)?;
                if ask.password.expose().chars().count() < 12 {
                    return Err(field(Code::PasswordShort, "password"));
                }
                if ask
                    .two_step
                    .as_ref()
                    .is_some_and(|t| t.code.expose() != TWO_STEP)
                {
                    return Err(field(Code::CodeWrong, "code"));
                }
                let admin = AdminDoc {
                    name: ask.name,
                    two_step: ask.two_step.is_some(),
                    invited: false,
                };
                match link {
                    Link::Device(_) => return Err(error(Code::LinkGone)),
                    Link::Welcome(Some(name)) | Link::Password(name) => {
                        let at = self.admin(&name)?;
                        self.state.admins[at] = admin;
                    }
                    Link::Welcome(None) => self.state.admins.push(admin),
                }
                self.links.remove(ask.code.expose());
                self.machine.remove("preset_used");
                self.written(true, None);
                self.session_doc()
            }
            Do::Change(ask) => self.change(ask, connection)?,
            Do::SetPassword(ask) => {
                if ask.current.expose() != PASSWORD {
                    return Err(field(Code::LoginWrong, "current"));
                }
                if ask.new.expose().chars().count() < 12 {
                    return Err(field(Code::PasswordShort, "new"));
                }
                self.note(LogAction::LoginChanged, None, None);
                Answer::Done
            }
            Do::SetTwoStep(ask) => self.set_two_step(true, &ask.code),
            Do::DropTwoStep(ask) => self.set_two_step(false, &ask.code),
            Do::Adopt(ask) => {
                let found = self.found(&ask.file)?;
                if found.ours {
                    return Err(error(Code::NameInUse));
                }
                if found.commands != ask.seen_commands {
                    return Err(error(Code::ChangedMeanwhile));
                }
                self.decide(ask.file, false)
            }
            Do::Apply(ask) | Do::Undo(ask) => {
                if self.found(&ask.file)?.seen != Some(ask.seen) {
                    return Err(error(Code::ChangedMeanwhile));
                }
                self.decide(ask.file, true)
            }
            Do::AdminLink(name) => {
                let name = match name {
                    Some(name) => name,
                    None => self
                        .state
                        .admins
                        .first()
                        .map(|a| a.name.clone())
                        .ok_or_else(|| error(Code::NotFound))?,
                };
                self.admin(name.as_str())?;
                let link = Link::Password(name.to_string());
                self.admin_link(name, link)
            }
            Do::PresetPassword(ask) => {
                if ask.password.expose().chars().count() < 12 {
                    return Err(field(Code::PasswordShort, "password"));
                }
                if self.state.admins.is_empty() {
                    self.state.admins.push(AdminDoc {
                        name: ask.name,
                        two_step: false,
                        invited: false,
                    });
                    self.written(true, None);
                }
                Answer::Done
            }
            Do::Check(ask) => {
                let steps = [
                    CheckName::Engine,
                    CheckName::Port,
                    CheckName::Forwarding,
                    CheckName::Nat,
                    CheckName::Dns,
                    CheckName::Clock,
                ];
                let first = ask.device.map(|_| CheckName::Device);
                let check = Check {
                    at: AT,
                    running: false,
                    passive: false,
                    steps: first
                        .into_iter()
                        .chain(steps)
                        .map(|step| CheckStep {
                            step,
                            exit: None,
                            result: CheckResult::Fine {
                                values: Default::default(),
                            },
                        })
                        .collect(),
                };
                self.live.check = Some(check.clone());
                Answer::Check(Box::new(check))
            }
            Do::Fix(_) => {
                self.live.faults.clear();
                self.written(false, None)
            }
            Do::Backup(ask) => {
                if ask
                    .passphrase
                    .is_some_and(|p| p.expose().chars().count() < 12)
                {
                    return Err(field(Code::PasswordShort, "passphrase"));
                }
                self.note(LogAction::BackedUp, None, None);
                Answer::Backup(Secret::new(BACKUP.to_owned()))
            }
            Do::Restore(ask) => {
                if ask.file.expose() != BACKUP {
                    return Err(field(Code::BackupDamaged, "file"));
                }
                if !ask.confirm_now {
                    self.hold(connection);
                }
                self.note(LogAction::Restored, None, None);
                let object = WrittenObject::Restored {
                    devices: self.state.devices.len() as u32,
                    address: self.state.server.address.clone(),
                    left_out: Vec::new(),
                };
                self.written(true, Some(object))
            }
            Do::EngineInstall => {
                // Started in web's folder it wants the files, and as the real one empties
                // `incoming/`, whatever it found.
                let there = [ENGINE_LIST, ENGINE_SIGNATURE, ENGINE_ARCHIVE]
                    .map(|name| std::fs::remove_file(format!("incoming/{name}")).is_ok());
                if std::path::Path::new("incoming").is_dir() && there != [true; 3] {
                    return Err(error(Code::NotFound));
                }
                self.machine.insert("engine".to_owned());
                self.account();
                self.live.job = Some(Job {
                    kind: JobKind::Install,
                    done: 5_000_000,
                    total: 5_000_000,
                    failed: None,
                });
                self.note(LogAction::EngineChanged, None, None);
                Answer::Done
            }
            Do::EngineRemove => {
                self.machine.remove("engine");
                self.machine.remove("linked");
                self.account();
                self.switch(false);
                self.live.job = None;
                self.note(LogAction::EngineChanged, None, None);
                Answer::Done
            }
            Do::Forestvpn(ForestVpnAsk::Pair) => {
                if !self.has("engine") {
                    return Err(error(Code::EngineMissing));
                }
                let pair = Pair {
                    code: Secret::new("FAKE-CODE".to_owned()),
                    open: "https://example.net/pair".to_owned(),
                    until: u64::from(u32::MAX),
                };
                self.live.pair = Some(pair.clone());
                Answer::Pairing(pair)
            }
            Do::Forestvpn(ForestVpnAsk::PairEnd) => {
                self.live.pair = None;
                Answer::Done
            }
            Do::Forestvpn(ForestVpnAsk::Link(_)) => {
                if !https {
                    return Err(error(Code::PairingHttps));
                }
                if !self.has("engine") {
                    return Err(error(Code::EngineMissing));
                }
                self.machine.insert("linked".to_owned());
                self.account();
                self.written(true, None)
            }
            Do::Forestvpn(ForestVpnAsk::Unlink) => {
                self.machine.remove("linked");
                self.account();
                self.move_to(ExitId::ForestVpn, &[]);
                let changed = self.state.apps.on;
                self.switch(false);
                self.written(changed, Some(WrittenObject::Apps(None)))
            }
            Do::Metrics => Answer::Metrics(format!(
                "# TYPE wgrest_devices gauge\nwgrest_devices {}\n",
                self.state.devices.len()
            )),
            Do::WebReport(report) => {
                self.state.server.served = report.certificate;
                self.state.server.newer_version = report.newer_version;
                self.live.job = report.download.or(self.live.job.take());
                Answer::Done
            }
            // Answered before they get here.
            Do::Logout | Do::Watch(_) | Do::Unwatch(_) | Do::Read(_) | Do::Confirm(_) => {
                error(Code::BadRequest)
            }
        })
    }
}

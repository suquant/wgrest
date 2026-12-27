//! One message: who sends it is checked here, across the wall from web, and then it is done.

use wgrest_core::code::Code;
use wgrest_core::model::{
    Admission, Change, DeviceId, ExitId, Hash, KeyOrLink, Name, NewExit, Secret, State, TokenKind,
};
use wgrest_core::wire::{
    Answer, Auth, ClientKind, Do, ForestVpnAsk, Hello, LinkState, Message, Problem, Reply, Via,
    WayIn, Written, WrittenObject, MAX_LINE,
};

use super::change::How;
use super::docs::{device_doc, exit_doc, network_doc};
use super::watch::Watch;
use super::{random, From, Keeper, To};
use crate::auth;

/// Watches at once; web takes 16 streams.
const WATCHES: usize = 64;
/// The most bytes that web may say of itself: they are in every document.
const REPORT: usize = 4096;

/// Who sends a message.
pub(super) enum By {
    /// The shell, which is root and whose socket is root's.
    Shell,
    Admin {
        name: String,
        fresh: bool,
        session: Secret,
    },
    Token {
        name: String,
        kind: TokenKind,
    },
}

impl By {
    /// The name in the change log.
    pub fn name(&self) -> &str {
        match self {
            Self::Shell => "shell",
            Self::Admin { name, .. } | Self::Token { name, .. } => name,
        }
    }

    /// The login that slow work has to find standing when it is done.
    pub fn login(&self) -> Option<Auth> {
        match self {
            Self::Admin { session, .. } => Some(Auth::Session(session.clone())),
            _ => None,
        }
    }

    /// The password was typed just now, or this is root.
    fn fresh(&self) -> Result<(), Problem> {
        match self {
            Self::Shell | Self::Admin { fresh: true, .. } => Ok(()),
            _ => Err(Code::PasswordAgain.into()),
        }
    }
}

/// Changes that a token may not make, because they need a password typed just now.
fn needs_fresh(what: &Change) -> bool {
    matches!(
        what,
        Change::AddAdmin(_) | Change::RemoveAdmin(_) | Change::AddToken(_) | Change::RemoveToken(_)
    )
}

/// The one code or token that a change hands out: what is stored of it, and what is shown once.
fn hand_out(what: &Change) -> Result<(Hash, Option<Secret>), Code> {
    let code = match what {
        Change::AddDevice(new) if new.key == KeyOrLink::Link => auth::link(random()?),
        Change::Replace {
            key: KeyOrLink::Link,
            ..
        }
        | Change::NewLink(_)
        | Change::AddAdmin(_) => auth::link(random()?),
        Change::AddToken(_) => Secret::new(format!("wgr_{}", auth::link(random()?).expose())),
        _ => return Ok((Hash([0; 32]), None)),
    };
    Ok((auth::digest(&code), Some(code)))
}

impl Keeper {
    pub(super) fn reply(&mut self, to: To, reply: Answer) {
        self.out.push_back((to.0, Reply { id: to.1, reply }));
    }

    pub(super) fn finish(&mut self, to: To, result: Result<Answer, Problem>) {
        let answer = result.unwrap_or_else(Answer::Error);
        self.reply(to, answer);
    }

    /// The keeper knows the shell by its socket, never by what a message leaves out: on web's
    /// socket a message without `via` is refused, and so is what only the shell may ask.
    pub(super) fn message(&mut self, from: From, message: Message) {
        let to = (from, message.id);
        let shell_only = match &message.act {
            Do::AdminLink(_) | Do::PresetPassword(_) => true,
            Do::Backup(ask) => ask.passphrase.is_none(),
            _ => false,
        };
        let done = if from.is_web() && (message.via.is_none() || shell_only) {
            Err(Code::BadRequest.into())
        } else {
            self.act(to, message)
        };
        match done {
            Ok(Some(answer)) => self.reply(to, answer),
            // It comes when the slow work is done.
            Ok(None) => {}
            Err(problem) => self.reply(to, Answer::Error(problem)),
        }
    }

    fn login_of(&mut self, from: From, auth: Option<&Auth>) -> Result<By, Problem> {
        if !from.is_web() {
            return Ok(By::Shell);
        }
        match auth {
            Some(Auth::Token(token)) => {
                let (name, kind) = auth::token(&self.loaded.state, token)?;
                Ok(By::Token { name, kind })
            }
            Some(Auth::Session(session)) => {
                let who = self.logins.session(session, self.now())?;
                Ok(By::Admin {
                    name: who.admin,
                    fresh: who.fresh,
                    session: session.clone(),
                })
            }
            None => Err(Code::LoginNeeded.into()),
        }
    }

    /// Whether the login that asked for slow work still stands now that it is done.
    pub(super) fn stands(&self, login: Option<&Auth>) -> Result<(), Problem> {
        let now = self.now();
        let ended = login.is_some_and(|auth| !self.logins.alive(&self.loaded.state, auth, now));
        if ended {
            return Err(Code::LoginNeeded.into());
        }
        Ok(())
    }

    /// The way the one who asks reaches the server.
    fn way_in(&self, via: Option<&Via>) -> WayIn {
        let Some(ip) = via.and_then(|v| v.ip).map(|ip| ip.to_canonical()) else {
            return WayIn::Local;
        };
        if ip.is_loopback() {
            return WayIn::Local;
        }
        for net in &self.want.networks {
            let at = |d: &&wgrest_core::model::Device| {
                d.address4.is_some_and(|a| ip == a) || d.address6.is_some_and(|a| ip == a)
            };
            if let Some(device) = net.devices.iter().find(at) {
                return WayIn::Network(net.name.clone(), device.id.clone());
            }
        }
        WayIn::Address(ip)
    }

    pub(super) fn how(&self, by: &str, via: Option<&Via>, confirm_now: bool) -> How {
        How {
            way: self.way_in(via),
            confirm_now,
            connection: via.map(|v| v.connection),
            by: by.to_owned(),
            ..How::own()
        }
    }

    fn act(&mut self, to: To, message: Message) -> Result<Option<Answer>, Problem> {
        let Message { via, auth, act, .. } = message;
        let via = via.as_ref().filter(|_| to.0.is_web());
        // What needs no login.
        let act = match act {
            Do::Hello => {
                return Ok(Some(Answer::Hello(Hello {
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                    build: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
                    max_line: MAX_LINE as u64,
                    certificate: self.want.server.certificate.clone(),
                })))
            }
            Do::Login(login) => return self.log_in(to, &login, via, auth).map(|()| None),
            Do::Page(ask) => {
                let good = self.logins.page(&ask.cookie, self.now());
                return Ok(Some(Answer::Page(good)));
            }
            Do::LinkOpen(ask) => {
                let found = auth::find(&self.want, &ask.code, self.now())?;
                return Ok(Some(Answer::Link(found.info)));
            }
            Do::LinkUse(ask) => return self.use_link(&ask, via).map(Some),
            Do::LinkWatch(ask) => {
                let device = self.logins.watched(&self.want, &ask.watch, self.now())?;
                return Ok(Some(Answer::LinkState(self.link_state(&device))));
            }
            Do::Welcome(ask) => return self.welcome(to, ask, via).map(|()| None),
            Do::WebReport(report) => {
                let size = serde_json::to_vec(&report).map_or(REPORT + 1, |text| text.len());
                if size > REPORT {
                    return Err(Code::TooLarge.into());
                }
                self.web_report = report;
                return Ok(Some(Answer::Done));
            }
            // It ends only what this connection began, also after the login has ended.
            Do::Unwatch(ask) => {
                self.watches.retain(|w| w.to != (to.0, ask.id));
                return Ok(Some(Answer::Done));
            }
            act => act,
        };
        let by = self.login_of(to.0, auth.as_ref())?;
        let kind = match &by {
            By::Token { kind, .. } => Some(*kind),
            _ => None,
        };
        if act == Do::Metrics {
            if !matches!(by, By::Shell) && kind != Some(TokenKind::Metrics) {
                return Err(Code::LoginNeeded.into());
            }
            return Ok(Some(Answer::Metrics(self.metrics())));
        }
        if kind == Some(TokenKind::Metrics) {
            return Err(Code::LoginNeeded.into());
        }
        let answer = match act {
            Do::Logout => {
                if let By::Admin { session, .. } = &by {
                    self.logins.logout(session);
                    self.save_sessions();
                }
                Answer::Done
            }
            Do::Read(wgrest_core::wire::Read::Locations) => {
                return self.locations(to).map(|()| None).map_err(Into::into)
            }
            Do::Read(what) => Answer::Doc(self.document(&what)?),
            Do::Watch(what) => return self.watch(to, what, auth).map(|()| None),
            Do::Change(ask) => {
                if needs_fresh(&ask.change) {
                    by.fresh()?;
                }
                // `--yes`, or `?confirm=now` with a token; never a browser's session.
                let now = ask.confirm_now && !matches!(by, By::Admin { .. });
                let how = self.how(by.name(), via, now);
                Answer::Written(Box::new(self.changed(ask.change, how)?))
            }
            Do::Confirm(ask) => {
                let connection = self.keeps_the_page(via)?;
                Answer::Written(Box::new(self.confirm(ask.id, connection)?))
            }
            Do::SetPassword(ask) => return self.set_password(to, ask, &by, via).map(|()| None),
            Do::SetTwoStep(ask) => self.set_two_step(&by, via, Some((ask.secret, ask.code)))?,
            Do::DropTwoStep(ask) => {
                by.fresh()?;
                self.drop_two_step(&by, via, &ask.code)?
            }
            Do::Adopt(ask) => {
                let now = ask.confirm_now && !matches!(by, By::Admin { .. });
                let how = self.how(by.name(), via, now);
                Answer::Written(Box::new(self.adopt(ask, how)?))
            }
            Do::Apply(ask) => {
                let now = ask.confirm_now && !matches!(by, By::Admin { .. });
                let how = self.how(by.name(), via, now);
                Answer::Written(Box::new(self.decide(ask, true, how)?))
            }
            Do::Undo(ask) => {
                let now = ask.confirm_now && !matches!(by, By::Admin { .. });
                let how = self.how(by.name(), via, now);
                Answer::Written(Box::new(self.decide(ask, false, how)?))
            }
            Do::AdminLink(name) => Answer::Written(Box::new(self.admin_link(name)?)),
            Do::PresetPassword(ask) => return self.preset(to, ask).map(|()| None),
            Do::Backup(ask) => {
                by.fresh()?;
                return self.backup(to, ask, &by).map(|()| None);
            }
            Do::Restore(ask) => {
                by.fresh()?;
                return self.restore(to, ask, &by, via).map(|()| None);
            }
            Do::EngineInstall => {
                by.fresh()?;
                let how = self.how(by.name(), via, true);
                return self.install_engine(to, how).map(|()| None);
            }
            Do::EngineRemove => {
                by.fresh()?;
                let how = self.how(by.name(), via, true);
                return self.ask_remove_engine(to, how);
            }
            Do::Forestvpn(ask) => {
                if ask == ForestVpnAsk::Unlink {
                    self.one_at_a_time()?;
                }
                let https = !to.0.is_web() || via.is_some_and(|v| v.https);
                let how = self.how(by.name(), via, true);
                self.ask_forestvpn(to, ask, https, how)?;
                return Ok(None);
            }
            Do::Check(ask) => self.start_check(ask.device)?,
            Do::Fix(ask) => {
                let how = self.how(by.name(), via, false);
                Answer::Written(Box::new(self.fix(ask.step, how)?))
            }
            // Answered above.
            Do::Hello
            | Do::Login(_)
            | Do::Page(_)
            | Do::LinkOpen(_)
            | Do::LinkUse(_)
            | Do::LinkWatch(_)
            | Do::Welcome(_)
            | Do::WebReport(_)
            | Do::Unwatch(_)
            | Do::Metrics => return Err(Code::BadRequest.into()),
        };
        Ok(Some(answer))
    }

    fn watch(
        &mut self,
        to: To,
        what: wgrest_core::wire::Read,
        auth: Option<Auth>,
    ) -> Result<(), Problem> {
        if self.watches.len() >= WATCHES {
            return Err(Code::Busy.into());
        }
        // The others ask the machine or read a file each time, which is at every turn.
        if what != wgrest_core::wire::Read::Live {
            return Err(Code::BadRequest.into());
        }
        let (answer, last) = self.watched_document(&what);
        let ends = matches!(answer, Answer::Error(_));
        self.reply(to, answer);
        if !ends {
            let auth = auth.filter(|_| to.0.is_web());
            self.watches.push(Watch {
                to,
                what,
                auth,
                last,
            });
        }
        Ok(())
    }

    fn link_state(&mut self, device: &DeviceId) -> LinkState {
        use wgrest_core::wire::DeviceState as S;
        match self.live().devices.get(device).map(|d| d.state.clone()) {
            Some(S::Online) => LinkState::Online,
            Some(S::NoInternet { .. }) => LinkState::NoInternet,
            _ => LinkState::Waiting,
        }
    }

    /// A change that a message asked for, with the object it wrote.
    fn changed(&mut self, what: Change, mut how: How) -> Result<Written, Problem> {
        let (secret, shown) = hand_out(&what)?;
        how.secret = secret;
        // The admin's word that the place may be changed, at the cost of a Free connection.
        let word = match &what {
            Change::AddExit(NewExit::ForestVpn(new)) => Some(new.spend_connection),
            Change::EditExit { edit, .. } if edit.location.is_some() => Some(edit.spend_connection),
            _ => None,
        };
        let mut made = self.make(what.clone(), how)?;
        if let Some(spend) = word {
            self.given_word(spend);
        }
        made.written.object = self.object(&what, &made.old, shown);
        Self::notes_as_made(&mut made.written.object, &made.exits);
        Ok(made.written)
    }

    fn object(
        &mut self,
        what: &Change,
        old: &State,
        shown: Option<Secret>,
    ) -> Option<WrittenObject> {
        use Change as C;
        let facts = self.parts.machine.facts().unwrap_or_default();
        let new = &self.want;
        let network = |name| {
            let net = new.networks.iter().find(|n| &n.name == name)?;
            Some(WrittenObject::Network(Box::new(network_doc(net, &facts)?)))
        };
        let had = |id: &DeviceId| {
            let mut all = old.networks.iter().flat_map(|n| &n.devices);
            all.find(|d| &d.id == id)
        };
        let device = |id: &DeviceId, shown: Option<Secret>| {
            let (net, device) = self.device(id)?;
            let before = had(id);
            let keyed = matches!(what, C::AddDevice(_) | C::Replace { .. })
                && matches!(
                    device.admission,
                    Admission::Active(_) | Admission::Paused { .. }
                );
            let file = keyed.then(|| self.file_of(id, ClientKind::Wireguard));
            let new_code_needed = before.is_some_and(|was| {
                matches!(what, C::Replace { .. })
                    || (was.access != device.access || was.address4 != device.address4)
            });
            Some(WrittenObject::Device {
                device: Box::new(device_doc(net, id)?),
                file: file.flatten().map(|f| f.file),
                link: shown,
                new_code_needed,
            })
        };
        let exit = |id: ExitId| {
            let exit = new.exits.iter().find(|e| e.id() == id)?;
            Some(WrittenObject::Exit {
                exit: exit_doc(new, exit),
                notes: Self::exit_notes(exit),
            })
        };
        match what {
            C::AddDevice(_) => {
                let mut all = new.networks.iter().flat_map(|n| &n.devices);
                let added = all.find(|d| had(&d.id).is_none())?;
                device(&added.id, shown)
            }
            C::EditDevice { id, .. }
            | C::Replace { id, .. }
            | C::NewLink(id)
            | C::CancelLink(id) => device(id, shown),
            C::AddNetwork(_) => {
                let mut all = new.networks.iter();
                let added = all.find(|n| old.networks.iter().all(|o| o.name != n.name))?;
                network(&added.name)
            }
            C::EditNetwork { name, .. } | C::Stop(name) | C::Start(name) => network(name),
            C::AddExit(_) => {
                let mut all = new.exits.iter();
                let added = all
                    .find(|e| old.exits.iter().all(|o| o.id() != e.id()))
                    .map(|e| e.id());
                // A second call for ForestVPN adds devices to the one there is.
                exit(added.unwrap_or(ExitId::ForestVpn))
            }
            C::EditExit { id, .. } => exit(*id),
            C::ForestVpnApps { .. } => Some(WrittenObject::Apps(None)),
            C::EditSettings { .. } => {
                Some(WrittenObject::Server(Box::new(self.server_doc(&facts))))
            }
            C::AddAdmin(admin) => Some(WrittenObject::Admin {
                name: admin.name.clone(),
                link: shown?,
            }),
            C::AddToken(token) => Some(WrittenObject::Token {
                name: token.name.clone(),
                token: shown?,
            }),
            _ => None,
        }
    }

    fn admin_link(&mut self, name: Option<Name>) -> Result<Written, Problem> {
        let code = auth::link(random()?);
        let setup = wgrest_core::model::Setup {
            hash: auth::digest(&code),
            until: self.now().wall.saturating_add(24 * 3600),
        };
        let what = Change::AdminLink {
            admin: name.clone(),
            setup,
        };
        let how = self.how("shell", None, true);
        let mut written = self.make(what, how)?.written;
        let admins = &self.want.admins;
        let admin = match &name {
            Some(name) => name.clone(),
            None => admins
                .first()
                .map(|a| a.name.clone())
                .ok_or(Code::NotFound)?,
        };
        written.object = Some(WrittenObject::Admin {
            name: admin,
            link: code,
        });
        Ok(written)
    }
}

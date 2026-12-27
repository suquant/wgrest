//! Passwords, links and backups. Whatever derives a key from a password or a passphrase is slow
//! on purpose and runs in a thread of its own.

use wgrest_core::code::Code;
use wgrest_core::model::{
    Certificate, Change, Etag, Hash, HostName, Name, PasswordHash, Refusal, Secret, SettingsEdit,
    TwoStep,
};
use wgrest_core::wire::{
    Answer, Auth, ClientKind, DeviceFile, LinkKind, LinkUse, LinkUsed, Login, NewPassword,
    PresetAsk, Problem, TwoStepOn, Via, Welcome,
};

use super::asks::By;
use super::change::How;
use super::{random, Job, Keeper, To};
use crate::auth::{self, Entered};
use crate::sys;

/// How long a preset password lasts.
const PRESET: u64 = 24 * 3600;

/// A login in the line.
pub(super) enum Waiting {
    Login {
        to: To,
        host: Option<HostName>,
        /// The session that the same browser had: the new one takes its place.
        was: Option<Secret>,
    },
    /// The present password, before a new one.
    Current {
        to: To,
        admin: String,
        new: Secret,
        by: How,
        session: Secret,
    },
}

/// What a hashed password is for.
pub(super) enum Then {
    Welcome {
        code: Hash,
        name: Name,
        two_step: Option<TwoStepOn>,
        host: Option<HostName>,
    },
    Password {
        admin: String,
        how: How,
        session: Secret,
    },
    Preset(Name),
}

fn field(mut refusal: Refusal, name: &'static str) -> Refusal {
    refusal.field = Some(name);
    refusal
}

impl Keeper {
    pub(super) fn log_in(
        &mut self,
        to: To,
        login: &Login,
        via: Option<&Via>,
        auth: Option<Auth>,
    ) -> Result<(), Problem> {
        let now = self.now();
        let ticket = self.logins.login(&self.loaded.state, login, via, now)?;
        let host = via.and_then(|v| v.host.clone());
        let was = match auth {
            Some(Auth::Session(session)) => Some(session),
            _ => None,
        };
        self.waiting
            .insert(ticket, Waiting::Login { to, host, was });
        self.next_check();
        Ok(())
    }

    fn next_check(&mut self) {
        if let Some(check) = self.logins.next(&self.loaded.state) {
            // Strangers keep this thread busy: it takes only what nothing else wants.
            self.spawn(move || {
                sys::stand_behind();
                Job::Checked(check.run())
            });
        }
    }

    pub(super) fn checked(&mut self, checked: auth::Checked) {
        let Ok(random) = random() else {
            return;
        };
        let now = self.now();
        let (ticket, answer) = self
            .logins
            .entered(&self.loaded.state, checked, random, now);
        match self.waiting.remove(&ticket) {
            Some(Waiting::Login { to, host, was }) => {
                let result = answer
                    .map_err(Problem::from)
                    .and_then(|entered| self.entered(entered, host, was));
                self.finish(to, result);
            }
            Some(Waiting::Current {
                to,
                admin,
                new,
                by,
                session,
            }) => match answer {
                Ok(Entered::Right) => {
                    let then = Then::Password {
                        admin,
                        how: by,
                        session,
                    };
                    self.hash(to, new, then);
                }
                Ok(_) => self.finish(to, Err(Code::NotReady.into())),
                Err(mut refusal) => {
                    if refusal.code == Code::LoginWrong {
                        refusal.field = Some("current");
                    }
                    self.finish(to, Err(refusal.into()));
                }
            },
            None => {}
        }
        self.next_check();
    }

    fn entered(
        &mut self,
        entered: Entered,
        host: Option<HostName>,
        was: Option<Secret>,
    ) -> Result<Answer, Problem> {
        match entered {
            Entered::Session(session) => {
                if let Some(was) = was {
                    // Nobody has it any more, so no logout would end it.
                    self.logins.logout(&was);
                    let was = Some(Auth::Session(was));
                    for watch in self.watches.iter_mut().filter(|w| w.auth == was) {
                        watch.auth = Some(Auth::Session(session.session.clone()));
                    }
                }
                self.save_sessions();
                self.first_address(host);
                Ok(Answer::Session(session))
            }
            // The preset password is replaced by the link's code before the code is told.
            Entered::Choose { admin, code, setup } => {
                let admin = Some(admin);
                self.make(Change::AdminLink { admin, setup }, How::own())?;
                Ok(Answer::Choose(code))
            }
            Entered::Right => Err(Code::BadRequest.into()),
        }
    }

    /// `Address` gets its first value from the name of the first login.
    fn first_address(&mut self, host: Option<HostName>) {
        let usable = |h: &HostName| {
            let ip = h.as_str().parse::<std::net::IpAddr>();
            h.as_str() != "localhost" && !ip.is_ok_and(|ip| ip.is_loopback())
        };
        let Some(address) = host.filter(usable) else {
            return;
        };
        // Nor the name of a proxy, which may be on a machine that no device can reach.
        let server = &self.want.server;
        let proxy = matches!(&server.certificate, Certificate::Proxy { name, .. }
            if name.as_str().eq_ignore_ascii_case(address.as_str()));
        if proxy || server.address.is_some() {
            return;
        }
        let edit = SettingsEdit {
            address: Some(address),
            ..SettingsEdit::default()
        };
        let what = Change::EditSettings {
            etag: Etag::Any,
            edit,
        };
        if let Err(problem) = self.make(what, How::own()) {
            eprintln!("address {}", problem.code);
        }
    }

    /// Hashes a new password in a thread.
    fn hash(&mut self, to: To, password: Secret, then: Then) {
        let asked = random().map_err(Refusal::from).and_then(|salt| {
            self.spawn_asked(move || {
                sys::stand_behind();
                Job::Hashed(to, then, auth::password(&password, salt))
            })
        });
        if let Err(refusal) = asked {
            self.finish(to, Err(refusal.into()));
        }
    }

    pub(super) fn hashed(&mut self, to: To, then: Then, hash: Result<PasswordHash, Refusal>) {
        let result = self.with_hash(then, hash);
        self.finish(to, result);
    }

    fn with_hash(
        &mut self,
        then: Then,
        hash: Result<PasswordHash, Refusal>,
    ) -> Result<Answer, Problem> {
        match then {
            Then::Password {
                admin,
                how,
                session,
            } => {
                let hash = hash.map_err(|r| field(r, "new"))?;
                // A setup link may have given the admin another password meanwhile.
                self.stands(Some(&Auth::Session(session.clone())))?;
                // The asker stays logged in; every other login of theirs ends with the change.
                let (own, salt) = (self.logins.own(&session), hash.salt);
                self.make(Change::SetPassword { admin, hash }, how)?;
                if let Some(own) = own {
                    self.logins.keep_own(&session, own, salt);
                    self.save_sessions();
                }
                Ok(Answer::Done)
            }
            Then::Preset(name) => {
                let what = Change::PresetAdmin {
                    name,
                    password: hash?,
                    until: self.now().wall.saturating_add(PRESET),
                };
                self.make(what, How::own())?;
                Ok(Answer::Done)
            }
            Then::Welcome {
                code,
                name,
                two_step,
                host,
            } => {
                let password = hash?;
                let now = self.now();
                let two_step: Option<TwoStep> = match two_step {
                    Some(on) => {
                        let taken = self.logins.code(&on.secret, &on.code, now);
                        taken.map_err(|r| field(r, "code"))?;
                        Some(on.secret)
                    }
                    None => None,
                };
                let what = Change::Welcome {
                    code,
                    name: name.clone(),
                    password,
                    two_step,
                };
                let how = How {
                    by: name.to_string(),
                    ..How::own()
                };
                self.make(what, how)?;
                let random = random()?;
                let session = self
                    .logins
                    .enter(&self.loaded.state, name.as_str(), random, now)?;
                self.save_sessions();
                self.first_address(host);
                Ok(Answer::Session(session))
            }
        }
    }

    pub(super) fn welcome(
        &mut self,
        to: To,
        ask: Welcome,
        via: Option<&Via>,
    ) -> Result<(), Problem> {
        let found = auth::find(&self.want, &ask.code, self.now())?;
        if found.info.kind == LinkKind::Device {
            return Err(Code::LinkGone.into());
        }
        let then = Then::Welcome {
            code: auth::digest(&ask.code),
            name: ask.name,
            two_step: ask.two_step,
            host: via.and_then(|v| v.host.clone()),
        };
        self.hash(to, ask.password, then);
        Ok(())
    }

    pub(super) fn preset(&mut self, to: To, ask: PresetAsk) -> Result<(), Problem> {
        // It takes the place of no admin who has a password of their own.
        if !self.want.unclaimed() {
            self.reply(to, Answer::Done);
            return Ok(());
        }
        self.hash(to, ask.password, Then::Preset(ask.name));
        Ok(())
    }

    pub(super) fn use_link(&mut self, ask: &LinkUse, via: Option<&Via>) -> Result<Answer, Problem> {
        let found = auth::find(&self.want, &ask.code, self.now())?;
        let device = found.device.ok_or(Code::LinkGone)?;
        let what = Change::UseLink {
            code: auth::digest(&ask.code),
            key: ask.public_key,
        };
        let how = self.how("link", via, true);
        self.make(what, how)?;
        let DeviceFile { file } = self
            .file_of(&device, ClientKind::Wireguard)
            .ok_or(Code::AddressNeeded)?;
        let now = self.now();
        let watch = self
            .logins
            .watch(device, ask.public_key, found.info.until, random()?, now);
        self.save_sessions();
        Ok(Answer::LinkUsed(LinkUsed {
            file: DeviceFile { file },
            watch,
        }))
    }

    pub(super) fn set_password(
        &mut self,
        to: To,
        ask: NewPassword,
        by: &By,
        via: Option<&Via>,
    ) -> Result<(), Problem> {
        let By::Admin { name, session, .. } = by else {
            return Err(Code::PasswordAgain.into());
        };
        let now = self.now();
        let ticket = self
            .logins
            .current(&self.loaded.state, name, &ask.current, via, now)?;
        let waiting = Waiting::Current {
            to,
            admin: name.clone(),
            new: ask.new,
            by: self.how(name, via, true),
            session: session.clone(),
        };
        self.waiting.insert(ticket, waiting);
        self.next_check();
        Ok(())
    }

    fn two_step_on(&self, name: &str) -> bool {
        let admins = self.loaded.state.admins.iter();
        let mine =
            |a: &&wgrest_core::model::Admin| a.name.as_str().to_lowercase() == name.to_lowercase();
        admins.filter(mine).any(|a| {
            matches!(
                a.login,
                wgrest_core::model::AdminLogin::Active {
                    two_step: Some(_),
                    ..
                }
            )
        })
    }

    pub(super) fn set_two_step(
        &mut self,
        by: &By,
        via: Option<&Via>,
        on: Option<(TwoStep, Secret)>,
    ) -> Result<Answer, Problem> {
        let By::Admin { name, .. } = by else {
            return Err(Code::PasswordAgain.into());
        };
        // Replacing them switches the present ones off.
        if self.two_step_on(name) && !matches!(by, By::Admin { fresh: true, .. }) {
            return Err(Code::PasswordAgain.into());
        }
        let set = match on {
            Some((secret, code)) => {
                let now = self.now();
                let taken = self.logins.code(&secret, &code, now);
                taken.map_err(|r| field(r, "code"))?;
                Some(secret)
            }
            None => None,
        };
        let what = Change::SetTwoStep {
            admin: name.clone(),
            set,
        };
        let how = self.how(name, via, true);
        self.make(what, how)?;
        self.save_sessions();
        Ok(Answer::Done)
    }

    pub(super) fn drop_two_step(
        &mut self,
        by: &By,
        via: Option<&Via>,
        code: &Secret,
    ) -> Result<Answer, Problem> {
        let By::Admin { name, .. } = by else {
            return Err(Code::PasswordAgain.into());
        };
        let present = self
            .loaded
            .state
            .admins
            .iter()
            .find_map(|a| match &a.login {
                wgrest_core::model::AdminLogin::Active {
                    two_step: Some(secret),
                    ..
                } if a.name.as_str().to_lowercase() == name.to_lowercase() => Some(secret.clone()),
                _ => None,
            });
        let present = present.ok_or(Code::NotFound)?;
        let now = self.now();
        let taken = self.logins.code(&present, code, now);
        taken.map_err(|r| field(r, "code"))?;
        self.set_two_step(by, via, None)
    }

    /// Keeps the hashes of the sessions until a reboot, so that a restart logs nobody out.
    pub(super) fn save_sessions(&mut self) {
        let Some(boot) = self.parts.machine.boot_id() else {
            return;
        };
        self.keep_in_run("sessions", &self.logins.save(&boot));
    }

    pub(super) fn restore_sessions(&mut self) {
        let saved = std::fs::read(self.parts.run.join("sessions"));
        if let (Ok(saved), Some(boot)) = (saved, self.parts.machine.boot_id()) {
            self.logins.restore(&saved, &boot, &self.loaded.state);
        }
    }

    /// Once a day the log is cut to 90 days, and the idle times of the sessions are kept.
    pub(super) fn daily(&mut self) {
        let now = self.now().boot.as_secs();
        if self.trimmed.is_some_and(|at| now < at + 600) {
            return;
        }
        self.save_sessions();
        if self.clock_ok() {
            if let Err(e) = crate::log::trim(&self.parts.log, self.now().wall) {
                eprintln!("log: {}", e.code);
            }
        }
        self.trimmed = Some(now);
    }
}

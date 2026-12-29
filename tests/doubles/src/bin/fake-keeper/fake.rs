//! Who may ask what, the documents, the watches and the confirm clock.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use wgrest_core::code::Code;
use wgrest_core::model::{BrokenFile, Change, DeviceId, Hash, IfName, Secret};
use wgrest_core::tunnel::IpNet;
use wgrest_core::wire::*;
use wgrest_doubles::lock;

pub const TOKEN: &str = "wgr_contract-test-token-not-a-secret";
pub const METRICS_TOKEN: &str = "wgr_contract-metrics-token-not-a-secret";
pub const SESSION: &str = "fake-session";
pub const PASSWORD: &str = "contract-password";
pub const TWO_STEP: &str = "123456";
pub const AT: u64 = 1_798_102_800;

/// What a link's code is for.
#[derive(Clone)]
pub enum Link {
    Device(DeviceId),
    Welcome(Option<String>),
    Password(String),
}

struct Watch {
    connection: u64,
    id: u64,
    what: Read,
    token: bool,
    last: Answer,
    out: UnixStream,
}

/// A risky change that is undone unless it is confirmed.
pub struct Pending {
    pub confirm: Confirm,
    pub connection: u64,
    pub state: StateDoc,
    pub live: Live,
}

pub struct Fake {
    pub state: StateDoc,
    pub live: Live,
    pub machine: BTreeSet<String>,
    pub held: Option<AppsLive>,
    pub writes: u64,
    pub session: bool,
    pub links: BTreeMap<String, Link>,
    /// Watch codes of used links, and whether their device was looked at once.
    pub watched: BTreeMap<String, (DeviceId, bool)>,
    pub found: Vec<FoundDoc>,
    pub log: Vec<LogEntry>,
    pub pending: Option<Pending>,
    pub confirm_seconds: u64,
    pub refuse: Option<Code>,
    watches: Vec<Watch>,
}

pub fn error(code: Code) -> Answer {
    Answer::Error(code.into())
}

pub fn field(code: Code, field: &str) -> Answer {
    let mut problem = Problem::from(code);
    problem.field = Some(field.to_owned());
    Answer::Error(problem)
}

/// Writes one line; false once the other side is gone.
pub fn send(mut out: &UnixStream, id: u64, reply: Answer) -> bool {
    let mut bytes = serde_json::to_vec(&Reply { id, reply }).unwrap();
    bytes.push(b'\n');
    out.write_all(&bytes).is_ok()
}

impl Fake {
    pub fn new(state: &str, machine: &[String], refuse: Option<Code>) -> Self {
        let mut file: Value = serde_json::from_str(state).expect("state.json");
        let found = |name: &str, ours: bool, seen: u8, commands: &[&str]| FoundDoc {
            file: name.parse().unwrap(),
            ours,
            devices: vec!["old phone".to_owned()],
            unnamed: 0,
            commands: commands.iter().map(|c| (*c).to_owned()).collect(),
            edits: ours
                .then(|| Edit {
                    kind: EditKind::DeviceAdded,
                    name: Some("old phone".to_owned()),
                })
                .into_iter()
                .collect(),
            broken: None::<BrokenFile>,
            seen: Some(Hash([seen; 32])),
        };
        let mut fake = Self {
            state: serde_json::from_value(file["state"].take()).expect("a state document"),
            live: serde_json::from_value(file["live"].take()).expect("a live document"),
            machine: BTreeSet::new(),
            held: None,
            writes: 1 << 32,
            session: false,
            links: [("fake-welcome".to_owned(), Link::Welcome(None))].into(),
            watched: BTreeMap::new(),
            found: vec![found("wg1", false, 0x11, &["PostUp = iptables -A FORWARD"])],
            log: vec![LogEntry {
                at: AT,
                admin: "shell".to_owned(),
                action: LogAction::DeviceAdded,
                device: "k7m2q9x4".parse().ok(),
                subject: None,
            }],
            pending: None,
            confirm_seconds: 60,
            refuse,
            watches: Vec::new(),
        };
        for flag in machine {
            if let Some(apps) = flag.strip_prefix("apps=") {
                let (name, reason) = apps.split_once(':').unwrap_or((apps, ""));
                fake.held = Some(AppsLive {
                    state: serde_json::from_value(json!(name)).expect("an apps state"),
                    reason: (!reason.is_empty())
                        .then(|| serde_json::from_value(json!(reason)).expect("a code")),
                    using: 0,
                    since: None,
                    name: Some("attic-server".to_owned()),
                });
            } else if let Some(seconds) = flag.strip_prefix("confirm_seconds=") {
                fake.confirm_seconds = seconds.parse().expect("seconds");
            } else {
                fake.machine.insert(flag.clone());
            }
        }
        if fake.has("changed") {
            fake.found.push(found("wg0", true, 0x22, &[]));
            fake.live.changed = vec![ChangedFile {
                file: "wg0".parse().unwrap(),
                at: AT,
                edits: fake.found[1].edits.clone(),
                broken: None,
            }];
        }
        fake.account();
        if fake.held.is_some() {
            fake.switch(true);
        }
        fake
    }

    /// The ranges of the networks, which `--state` can put on loopback.
    pub fn inside(&self) -> Vec<IpNet> {
        let networks = self.state.networks.iter();
        networks
            .flat_map(|n| [Some(n.address4), n.address6])
            .flatten()
            .map(|a| a.network())
            .collect()
    }

    pub fn has(&self, what: &str) -> bool {
        self.machine.contains(what)
    }

    /// `live.forestvpn` as the engine and the account are.
    pub fn account(&mut self) {
        let linked = self.has("linked");
        let free = self.has("free") || !linked;
        self.live.forestvpn = self.has("engine").then(|| ForestVpnLive {
            refused_change: None,
            linked,
            tier: Some(if free { Tier::Free } else { Tier::Premium }),
            city: Some("London".to_owned()),
        });
    }

    pub fn switch(&mut self, on: bool) {
        self.state.apps.on = on;
        self.live.apps = on.then(|| {
            self.held.clone().unwrap_or(AppsLive {
                state: AppsState::Connecting,
                reason: None,
                using: 0,
                since: None,
                name: None,
            })
        });
    }

    /// The document that was asked for, as it is now.
    fn doc(&self, what: &Read) -> Answer {
        let found = |name: &IfName| self.found.iter().find(|f| &f.file == name);
        let device = |id: &DeviceId| self.state.devices.iter().find(|d| &d.id == id);
        let doc = match what {
            Read::State => Document::State(Box::new(self.state.clone())),
            Read::Live => Document::Live(Box::new(self.live.clone())),
            Read::NetworkFile(name) => {
                let Some(net) = self.state.networks.iter().find(|n| &n.name == name) else {
                    return error(Code::NotFound);
                };
                Document::NetworkFile(format!(
                    "[Interface]\nPrivateKey = (hidden)\nAddress = {}\nListenPort = {}\n",
                    net.address4.addr(),
                    net.port
                ))
            }
            Read::Files => Document::Files(self.found.clone()),
            Read::File(name) => match found(name) {
                Some(file) => Document::File(Box::new(file.clone())),
                None => return error(Code::NotFound),
            },
            Read::Log => Document::Log(self.log.iter().rev().cloned().collect()),
            Read::Engine => Document::Engine(EngineDoc {
                publisher: "ForestVPN".to_owned(),
                licence: "You may use this program free of charge. Made up for the tests."
                    .to_owned(),
                contacts: vec!["api.example.net".to_owned()],
                url: Some("https://downloads.example.net/fv".to_owned()),
                version: Some("1.0.0".to_owned()),
                size: Some(5_000_000),
                sha256: Some(Hash([0x33; 32])),
                installed: self.has("engine").then(|| "1.0.0".to_owned()),
                downloads: true,
                available: true,
            }),
            Read::Traffic(id) => {
                if device(id).is_none() {
                    return error(Code::NotFound);
                }
                Document::Traffic(
                    (0..24)
                        .map(|hour| Hour {
                            at: AT - (23 - hour) * 3600,
                            down: hour * 1000,
                            up: hour * 100,
                        })
                        .collect(),
                )
            }
            Read::Locations if !self.has("engine") => return error(Code::EngineMissing),
            Read::Locations => Document::Locations(
                [
                    ("sg-sin", "Singapore", "Singapore", Tier::Free),
                    ("at-vie", "Vienna", "Austria", Tier::Premium),
                ]
                .map(|(id, city, country, min_tier)| LocationDoc {
                    id: id.parse().unwrap(),
                    city: city.to_owned(),
                    country: country.to_owned(),
                    min_tier,
                    locked: min_tier == Tier::Premium && (self.has("free") || !self.has("linked")),
                })
                .into(),
            ),
            Read::Report => Document::Report("engine: fine\nforwarding: fine\n".to_owned()),
            Read::DeviceFile { device: id, .. } => match device(id).and_then(|d| self.file(d)) {
                Some(file) => Document::DeviceFile(DeviceFile { file }),
                None => return error(Code::NotFound),
            },
        };
        Answer::Doc(doc)
    }

    /// Sends each watch its document, if it is not the one it has.
    pub fn push(&mut self) {
        let mut watches = std::mem::take(&mut self.watches);
        watches.retain_mut(|watch| {
            let doc = self.doc(&watch.what);
            if doc == watch.last {
                return true;
            }
            watch.last = doc.clone();
            send(&watch.out, watch.id, doc)
        });
        self.watches = watches;
    }

    pub fn gone(&mut self, connection: u64) {
        self.watches.retain(|w| w.connection != connection);
    }

    /// The engine has connected by the time somebody looks.
    fn settle(&mut self) {
        if self.held.is_none() {
            if let Some(apps) = &mut self.live.apps {
                apps.state = AppsState::On;
            }
        }
    }

    /// Takes one message, writes its answer and then what the watches are due. False ends the
    /// connection.
    pub fn answer(
        fake: &Arc<Mutex<Self>>,
        message: Message,
        out: &UnixStream,
        connection: u64,
        shell: bool,
    ) -> bool {
        let mut this = lock(fake);
        let id = message.id;
        let waiting = this.pending.as_ref().map(|p| p.confirm.id);
        let reply = this.check_and_act(message, out, connection, shell);
        let sent = send(out, id, reply);
        this.push();
        // A change that now waits for its confirm gets a clock.
        let now = this.pending.as_ref().map(|p| p.confirm.id);
        if let Some(number) = now.filter(|n| Some(*n) != waiting) {
            let (fake, after) = (Arc::clone(fake), Duration::from_secs(this.confirm_seconds));
            thread::spawn(move || {
                thread::sleep(after);
                let mut this = lock(&fake);
                if this
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.confirm.id == number)
                {
                    this.undo();
                    this.push();
                }
            });
        }
        sent
    }

    fn undo(&mut self) {
        if let Some(pending) = self.pending.take() {
            self.state = pending.state;
            self.live = pending.live;
        }
    }

    fn check_and_act(
        &mut self,
        message: Message,
        out: &UnixStream,
        connection: u64,
        shell: bool,
    ) -> Answer {
        let shell_only = match &message.act {
            Do::AdminLink(_) | Do::PresetPassword(_) => true,
            Do::Backup(ask) => ask.passphrase.is_none(),
            _ => false,
        };
        // As the keeper: it knows the shell by its socket only.
        if !shell && (message.via.is_none() || shell_only) {
            return error(Code::BadRequest);
        }
        let token = matches!(message.auth, Some(Auth::Token(_)));
        let (all, metrics) = match &message.auth {
            Some(Auth::Token(t)) => (t.expose() == TOKEN, t.expose() == METRICS_TOKEN),
            Some(Auth::Session(s)) => (self.session && s.expose() == SESSION, false),
            None => (false, false),
        };
        match &message.act {
            Do::Hello
            | Do::Login(_)
            | Do::Page(_)
            | Do::LinkOpen(_)
            | Do::LinkUse(_)
            | Do::LinkWatch(_)
            | Do::Welcome(_)
            | Do::WebReport(_) => {}
            Do::Metrics if !shell && !metrics => return error(Code::LoginNeeded),
            Do::Metrics => {}
            _ if !shell && !all => return error(Code::LoginNeeded),
            // These need the password typed just now, or at least a session.
            Do::SetPassword(_)
            | Do::SetTwoStep(_)
            | Do::DropTwoStep(_)
            | Do::Backup(_)
            | Do::Restore(_)
            | Do::EngineInstall
            | Do::EngineRemove
                if token =>
            {
                return error(Code::PasswordAgain)
            }
            Do::Change(ask)
                if token
                    && matches!(
                        ask.change,
                        Change::AddAdmin(_)
                            | Change::RemoveAdmin(_)
                            | Change::AddToken(_)
                            | Change::RemoveToken(_)
                    ) =>
            {
                return error(Code::PasswordAgain)
            }
            _ => {}
        }
        let writes = matches!(
            message.act,
            Do::Change(_)
                | Do::SetPassword(_)
                | Do::SetTwoStep(_)
                | Do::DropTwoStep(_)
                | Do::Adopt(_)
                | Do::Apply(_)
                | Do::Undo(_)
                | Do::AdminLink(_)
                | Do::PresetPassword(_)
                | Do::Fix(_)
                | Do::Restore(_)
                | Do::EngineInstall
                | Do::EngineRemove
                | Do::Forestvpn(ForestVpnAsk::Link(_) | ForestVpnAsk::Unlink)
                | Do::LinkUse(_)
                | Do::Welcome(_)
        );
        if writes {
            if let Some(code) = self.refuse.take() {
                return error(code);
            }
            if self.pending.is_some() {
                let mut problem = Problem::from(Code::ChangePending);
                let seconds = wgrest_core::code::Value::Number(self.confirm_seconds);
                problem.values.insert("retry_in".to_owned(), seconds);
                return Answer::Error(problem);
            }
        }
        let via = message.via.as_ref();
        let https = shell || via.is_some_and(|v| v.https);
        let newer = via.map_or(u64::MAX, |v| v.connection);
        match message.act {
            Do::Watch(what) => {
                let doc = self.doc(&what);
                if let (Answer::Doc(_), Ok(out)) = (&doc, out.try_clone()) {
                    self.watches.push(Watch {
                        connection,
                        id: message.id,
                        what,
                        token,
                        last: doc.clone(),
                        out,
                    });
                }
                doc
            }
            Do::Unwatch(unwatch) => {
                self.watches
                    .retain(|w| (w.connection, w.id) != (connection, unwatch.id));
                Answer::Done
            }
            Do::Read(what) => {
                let doc = self.doc(&what);
                if what == Read::Live {
                    self.settle();
                }
                doc
            }
            Do::Logout => {
                if !token {
                    self.session = false;
                }
                self.watches
                    .retain(|w| w.connection != connection || w.token != token);
                Answer::Done
            }
            Do::Confirm(ask) => match &self.pending {
                // One from the shell, which has no connection of web, is always taken.
                Some(p) if p.confirm.id == ask.id && (via.is_none() || newer > p.connection) => {
                    self.pending = None;
                    self.live.confirm = None;
                    self.written(true, None)
                }
                _ => error(Code::ConfirmGone),
            },
            act => self.act(act, https, newer),
        }
    }

    pub fn session_doc(&mut self) -> Answer {
        self.session = true;
        Answer::Session(Session {
            session: Secret::new(SESSION.to_owned()),
            cookie: Secret::new("fake-cookie".to_owned()),
            until: u64::from(u32::MAX),
        })
    }
}

//! The one thread that owns the state. Everything reaches it as an event: a message of web or
//! the shell, a change in the kernel, the result of slow work, or time that has passed. It
//! checks the login of each message, applies a change to the machine, saves it and only then
//! says so.
//!
//! Work that waits on something else, such as a probe, ForestVPN or the check, runs in a thread
//! of its own and comes back as an event.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ring::rand::SecureRandom;

use wgrest_core::code::Code;
use wgrest_core::model::{
    Change, DeviceId, ExitId, HostFile, IfName, PasswordHash, Refusal, StartedBy, State,
};
use wgrest_core::tunnel::{NetPlan, Now, Seen};
use wgrest_core::wire::{
    Answer, AppsLive, Auth, Check, CheckStep, EngineDoc, ExitStatus, ExitTarget, Facts, Fault,
    FixStep, ForestVpnCtx, Message, Pair, Probe, Reply, Standing, Step, WebReport,
};

mod account;
mod asks;
mod backup;
mod change;
mod checkup;
mod docs;
mod entry;
mod exits;
mod files;
mod held;
mod jobs;
mod journal;
mod ours;
mod parts;
mod refused;
mod routine;
mod watch;
mod web;

use crate::auth;
use crate::net::Wake;
use crate::seams::{Engine, Loaded, Stamp, Store, StoreError, Supervisor};
pub use account::ForestVpn;

/// The user that web runs as.
pub const WEB_USER: &str = "wgrest";
/// Web's root folder.
pub const WEB_ROOT: &str = "/var/lib/wgrest/web";

/// Lines of readers that wait for the thread: none, so that each connection holds one in memory.
const QUEUE: usize = 0;

/// Work for a thread of its own.
pub type Slow<T> = Box<dyn FnOnce() -> T + Send>;
/// The check as work for a thread: it says the steps each time one is done.
pub type Walk = Box<dyn FnOnce(&mut dyn FnMut(Vec<CheckStep>)) -> Result<(), Fault> + Send>;

/// The machine as the keeper needs it, so that tests run without a kernel.
pub trait Machine {
    /// The time.
    fn now(&self) -> Now;
    /// Whether the kernel calls the wall clock synchronised.
    fn clock_synchronised(&self) -> bool;
    /// The kernel's number of this boot; without it no session outlives a restart.
    fn boot_id(&self) -> Option<String>;
    /// What the machine is like now.
    fn facts(&self) -> Result<Facts, Fault>;
    /// One step of the plan.
    fn apply(&self, plan: &NetPlan, step: Step) -> Result<(), Fault>;
    /// Removes an interface of ours.
    fn link_del(&self, net: &IfName) -> Result<(), Fault>;
    /// What starts this network's file at boot.
    fn started_by(&self, net: &IfName) -> StartedBy;
    /// Stops `wg-quick@` from starting it at boot.
    fn wg_quick_off(&self, net: &IfName) -> Result<(), Fault>;
    /// The address of `host:port`, asked of the resolver.
    fn resolve(&self, endpoint: String) -> Slow<Option<SocketAddr>>;
    /// One packet to each of these devices, through its tunnel.
    fn call(&self, devices: &[IpAddr]);
    /// The packets that came to each network's port.
    fn arrived(&self) -> BTreeMap<IfName, u64>;
    /// The kernel's events, if they can be read.
    fn wake(&self) -> Option<Receiver<Wake>>;
    /// What is known of the closed engine and ForestVPN.
    fn forestvpn(&self) -> ForestVpnCtx;
    /// One DNS question through an exit.
    fn probe(&self, target: ExitTarget, now: Now) -> Slow<Probe>;
    /// The check that sends packets.
    fn check(&self, state: State, device: Option<DeviceId>) -> Walk;
    /// Switches forwarding on or puts the NAT rule back.
    fn fix(&self, step: FixStep) -> Result<(), Fault>;
    /// What is known of the closed engine's file.
    fn engine_facts(&self) -> Result<EngineDoc, Refusal>;
    /// Checks and installs what lies in `incoming/`; gives the release's number.
    fn engine_install(&self, lowest_seq: u64) -> Slow<Result<u64, Refusal>>;
    /// Goes back to the engine before the one in use.
    fn engine_back(&self) -> Result<(), Refusal>;
    /// Removes the engine.
    fn engine_remove(&self) -> Result<(), Refusal>;
    /// The hosting company's file.
    fn host(&self) -> HostFile;
    /// The server's name.
    fn host_name(&self) -> String;
}

/// What the keeper is made of.
pub struct KeeperParts {
    /// Where the state lives.
    pub store: Box<dyn Store>,
    /// Who runs the engine units.
    pub supervisor: Box<dyn Supervisor>,
    /// The kernel.
    pub kernel: Arc<dyn Engine>,
    /// fvpnq's sockets.
    pub text: Arc<dyn Engine>,
    /// The closed engine's sockets.
    pub forestvpn: Arc<dyn ForestVpn>,
    /// Everything else of the machine.
    pub machine: Box<dyn Machine>,
    /// Where sessions and engine files are kept until a reboot.
    pub run: PathBuf,
    /// The change log.
    pub log: PathBuf,
    /// Where the shell's socket is; none has no shell.
    pub socket: Option<PathBuf>,
    /// How long a risky change waits to be kept.
    pub confirm: Duration,
}

/// One end of a talk. Each web process and each connection of the shell has its own number, so
/// that an answer that comes late is never given to the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum From {
    Web(u64),
    Shell(u64),
}

impl From {
    fn is_web(self) -> bool {
        matches!(self, Self::Web(_))
    }
}

/// Where an answer goes: the connection and the message's id.
type To = (From, u64);

/// What reaches the thread.
enum Event {
    Line(From, Box<Message>),
    Gone(From),
    Shell(std::os::unix::net::UnixStream),
    /// Whether this web process answers.
    Alive(From, bool),
    Wake(Wake),
    Done(Box<Job>),
    /// The same for a job that somebody asked for.
    Asked(Box<Job>),
}

/// The result of work that is too slow for the thread.
enum Job {
    Checked(auth::Checked),
    Hashed(To, entry::Then, Result<PasswordHash, Refusal>),
    Sealed(
        To,
        Option<Auth>,
        Result<wgrest_core::model::Secret, Refusal>,
    ),
    Opened(To, backup::Opened),
    Read(IfName, Result<Option<Seen>, Fault>),
    Probed(ExitId, Probe),
    Status(Result<ExitStatus, Refusal>),
    Ticked(bool, AppsLive),
    Resolved(String, Option<SocketAddr>),
    Placed(Option<bool>, Result<(), Refusal>),
    Paired(To, Result<Pair, Refusal>),
    Linked(To, change::How, Result<(), Refusal>),
    Unlinked(To, change::How, account::Then, Result<(), Refusal>),
    Answered(To, Result<Answer, Refusal>),
    Installed(To, change::How, Result<u64, Refusal>),
    Steps(Vec<CheckStep>),
    Walked(Result<(), Fault>),
}

/// The keeper.
pub struct Keeper {
    parts: KeeperParts,
    /// The state as it was last saved.
    loaded: Loaded,
    /// How the files looked before they were read; none after a save, so that an edit made
    /// beside it is seen.
    stamp: Option<Stamp>,
    /// What runs: the saved state, what a full disk did not take, or a change that waits.
    want: State,
    held: Vec<Change>,
    pending: Option<change::Pending>,
    changes: u64,
    logins: auth::Logins,
    waiting: BTreeMap<u64, entry::Waiting>,
    jobs: usize,
    /// Slow work that runs in turn, and what waits for its turn.
    in_turn: usize,
    turns: VecDeque<Slow<Job>>,
    routine: routine::Routine,
    files: files::Files,
    sight: watch::Sight,
    watches: Vec<watch::Watch>,
    /// When the watches last got their documents, and whether nothing but a message has come
    /// since: a stranger who asks much must not make a document of everything each time.
    pushed: Duration,
    asked_only: bool,
    web_report: WebReport,
    away: exits::Away,
    /// The check that runs or ran last.
    check: Option<Check>,
    installing: bool,
    out: VecDeque<(From, Reply)>,
    sender: SyncSender<Event>,
    events: Receiver<Event>,
    trimmed: Option<u64>,
    /// The newest time that is known, for a clock nobody synchronised.
    newest: u64,
    /// The faults that are not the routine's, each with the time it was first seen.
    beside: Vec<Standing>,
    /// The addresses that the dashboard cannot listen on: since which time since boot, and
    /// whether another program has them.
    deaf: BTreeMap<SocketAddr, (Duration, bool)>,
    /// Whether the kernel's events reach the thread; without them the timer runs oftener.
    events_come: bool,
}

/// The user and group of a name in `/etc/passwd`, which is where the installer puts ours.
pub fn user(name: &str) -> Option<(u32, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name).then_some(())?;
        let uid = fields.nth(1)?.parse().ok()?;
        Some((uid, fields.next()?.parse().ok()?))
    })
}

fn random<const N: usize>() -> Result<[u8; N], Code> {
    let mut bytes = [0; N];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Code::NotReady)?;
    Ok(bytes)
}

impl Keeper {
    /// Reads the state.
    pub fn start(mut parts: KeeperParts) -> Result<Self, StoreError> {
        let loaded = parts.store.load()?;
        let (sender, events) = mpsc::sync_channel(QUEUE);
        let wake = parts.machine.wake();
        let events_come = wake.is_some();
        if let Some(wake) = wake {
            let sender = sender.clone();
            thread::spawn(move || {
                for wake in wake {
                    if sender.send(Event::Wake(wake)).is_err() {
                        return;
                    }
                }
            });
        }
        let mut keeper = Self {
            want: loaded.state.clone(),
            loaded,
            stamp: None,
            held: Vec::new(),
            pending: None,
            // No confirm of a page that was open before a restart fits a change made after it.
            changes: parts.machine.now().wall,
            logins: auth::Logins::default(),
            waiting: BTreeMap::new(),
            jobs: 0,
            in_turn: 0,
            turns: VecDeque::new(),
            routine: routine::Routine::default(),
            files: files::Files::default(),
            sight: watch::Sight::default(),
            watches: Vec::new(),
            pushed: Duration::ZERO,
            asked_only: false,
            web_report: WebReport::default(),
            away: exits::Away::default(),
            check: None,
            installing: false,
            out: VecDeque::new(),
            sender,
            events,
            trimmed: None,
            newest: 0,
            beside: Vec::new(),
            deaf: BTreeMap::new(),
            events_come,
            parts,
        };
        if !keeper.events_come {
            keeper.routine.no_events();
        }
        keeper.newest = keeper.newest_known();
        keeper.recall();
        keeper.recall_ours();
        keeper.recall_held();
        keeper.restore_sessions();
        keeper.look_at_files();
        keeper.take_new_files();
        Ok(keeper)
    }

    /// The state that runs.
    pub fn state(&self) -> &State {
        &self.want
    }

    /// Applies every network, as at start. Returns what did not work.
    pub fn apply_all(&mut self) -> Vec<Fault> {
        self.run_routine();
        self.routine.faults().cloned().collect()
    }

    /// The answer to one message from web's socket.
    pub fn answer(&mut self, message: Message) -> Reply {
        self.ask(From::Web(0), message)
    }

    /// The answer to one message from the shell's socket, which is root's alone.
    pub fn answer_shell(&mut self, message: Message) -> Reply {
        self.ask(From::Shell(0), message)
    }

    /// Takes one message from web's socket; its answer is one of the next lines.
    pub fn hear(&mut self, message: Message) {
        self.message(From::Web(0), message);
    }

    /// Web's end of the talk was closed.
    pub fn web_gone(&mut self) {
        self.gone(From::Web(0));
    }

    fn ask(&mut self, from: From, message: Message) -> Reply {
        let id = message.id;
        // What has come in meanwhile first.
        self.turn(Duration::ZERO);
        self.message(from, message);
        loop {
            let at = self.out.iter().position(|(c, r)| *c == from && r.id == id);
            if let Some((_, reply)) = at.and_then(|at| self.out.remove(at)) {
                return reply;
            }
            self.turn(Duration::from_millis(50));
        }
    }

    /// The next line that goes out by itself, such as a watch's document. Waits for it.
    pub fn next_line(&mut self) -> Reply {
        loop {
            if let Some((_, reply)) = self.out.pop_front() {
                return reply;
            }
            self.turn(Duration::from_millis(50));
        }
    }

    /// Waits for one event at most this long, then looks at the clocks and the watches.
    fn turn(&mut self, wait: Duration) {
        if let Ok(event) = self.events.recv_timeout(wait) {
            self.happened(event);
        } else {
            self.asked_only = false;
        }
        self.tick();
    }

    fn happened(&mut self, event: Event) {
        self.asked_only = matches!(event, Event::Line(..));
        match event {
            Event::Line(from, message) => self.message(from, *message),
            Event::Gone(from) => self.gone(from),
            Event::Wake(wake) => self.woken(wake),
            Event::Done(job) => {
                self.turn_over(&job);
                self.done(*job);
            }
            Event::Asked(job) => {
                self.jobs -= 1;
                self.done(*job);
            }
            // Sockets and processes are the loop's of `run`.
            Event::Shell(_) | Event::Alive(..) => {}
        }
    }

    /// What is due by the clock, and what the watches have not seen yet.
    pub fn tick(&mut self) {
        self.confirm_clock();
        self.look_at_files_in_time();
        self.end_devices();
        // Before the routine, which leaves out an engine that owes an answer.
        self.read_engines();
        self.watch_exits();
        self.run_in_time();
        self.retry_save();
        self.daily();
        self.beside = self.faults_beside();
        self.push();
    }

    fn gone(&mut self, from: From) {
        self.watches.retain(|w| w.to.0 != from);
        if from.is_web() {
            // What it was fetching went with it, and the next one knows nothing of that.
            self.web_report.download = None;
        }
    }

    fn done(&mut self, job: Job) {
        match job {
            Job::Checked(checked) => self.checked(checked),
            Job::Hashed(to, then, hash) => self.hashed(to, then, hash),
            Job::Sealed(to, login, sealed) => self.sealed(to, login.as_ref(), sealed),
            Job::Opened(to, opened) => self.opened(to, opened),
            Job::Read(net, seen) => self.was_read(net, seen),
            Job::Probed(id, probe) => self.probed(id, probe),
            Job::Status(status) => self.said_status(status),
            Job::Ticked(wanted, live) => self.ticked(wanted, live),
            Job::Resolved(name, address) => self.resolved(name, address),
            Job::Placed(retry, done) => self.placed(retry, done),
            Job::Paired(to, pair) => self.paired(to, pair),
            Job::Linked(to, how, done) => self.linked(to, how, done),
            Job::Unlinked(to, how, then, done) => self.signed_out(to, how, then, done),
            Job::Answered(to, answer) => self.finish(to, answer.map_err(Into::into)),
            Job::Installed(to, how, done) => self.installed(to, how, done),
            Job::Steps(steps) => self.checked_steps(steps),
            Job::Walked(done) => self.walked(done),
        }
    }

    fn now(&self) -> Now {
        self.parts.machine.now()
    }
}

/// Makes kernel, files and units match the state once: `wgrest up`.
/// Nothing is done while a keeper runs: it knows more, such as a change that waits.
pub fn up(parts: KeeperParts) -> Result<(), Vec<Fault>> {
    let lock = std::fs::create_dir_all(&parts.run)
        .and_then(|()| crate::sys::try_lock(&parts.run.join("lock")));
    let _lock = match lock {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => return Ok(()),
        // The tunnels matter more.
        Err(e) => {
            said("lock", e);
            None
        }
    };
    let mut keeper = Keeper::start(parts).map_err(|e| {
        eprintln!("state: {} {e:?}", e.code());
        vec![Fault::not_ready(Step::Guard)]
    })?;
    keeper.end_devices();
    let mut faults = keeper.apply_all();
    // A provider's server with a host name gets its address before we leave.
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while !keeper.away.looking.is_empty() && std::time::Instant::now() < end {
        keeper.turn(Duration::from_millis(100));
        faults = keeper.routine.faults().cloned().collect();
    }
    if faults.is_empty() {
        Ok(())
    } else {
        Err(faults)
    }
}

/// An error of the system from a thread that could not be started or a socket.
fn said(what: &str, error: io::Error) {
    eprintln!("{what}: {error}");
}

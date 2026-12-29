//! The sockets: web's child with the sockets it listens on, and the shell's. A line to web
//! never waits: a thread writes it, and a web that does not read is ended.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use wgrest_core::code::Code;
use wgrest_core::model::{Certificate, Change, HostName, Reachable, Server};
use wgrest_core::wire::{Answer, Do, Listen, Message, Problem, Reply, Via, MAX_LINE};

use super::{said, user, Event, From, Keeper, WEB_ROOT, WEB_USER};
use crate::net::has_ipv6;
use crate::{supervise, sys};

/// What may wait to be written to one connection.
const BACKLOG: usize = 8 << 20;
/// How often web is asked for a sign of life, and how long it has for it.
const ASK: Duration = Duration::from_secs(10);
/// How often systemd is told that the thread works; its limit is 60 s.
const TELL: Duration = Duration::from_secs(15);

/// The writing end of one connection.
struct Writer {
    lines: mpsc::Sender<(Vec<u8>, Vec<TcpListener>)>,
    queued: Arc<AtomicUsize>,
    stream: UnixStream,
}

impl Writer {
    fn new(stream: &UnixStream) -> io::Result<Self> {
        let (lines, waiting) = mpsc::channel::<(Vec<u8>, Vec<TcpListener>)>();
        let queued = Arc::new(AtomicUsize::new(0));
        let out = stream.try_clone()?;
        out.set_write_timeout(Some(Duration::from_secs(5)))?;
        let written = queued.clone();
        thread::Builder::new().spawn(move || {
            for (line, sockets) in waiting {
                let done = (|| {
                    let handles: Vec<_> = sockets.iter().map(AsRawFd::as_raw_fd).collect();
                    let sent = if handles.is_empty() {
                        0
                    } else {
                        sys::send_with_handles(&out, &line, &handles)?
                    };
                    (&out).write_all(line.get(sent..).unwrap_or_default())
                })();
                written.fetch_sub(line.len(), Ordering::Relaxed);
                if done.is_err() {
                    // The reader sees the end and says that it is gone.
                    let _ = out.shutdown(Shutdown::Both);
                    return;
                }
            }
        })?;
        Ok(Self {
            lines,
            queued,
            stream: stream.try_clone()?,
        })
    }

    fn send(&self, reply: &Reply, sockets: Vec<TcpListener>) {
        let id = reply.id;
        let Ok(mut line) = serde_json::to_vec(reply) else {
            return;
        };
        // Web gives up a keeper whose line is longer, and with it every page that is open.
        if line.len() > MAX_LINE {
            let reply = Answer::Error(Code::TooLarge.into());
            line = serde_json::to_vec(&Reply { id, reply }).unwrap_or_default();
        }
        line.push(b'\n');
        if self.queued.load(Ordering::Relaxed) + line.len() > BACKLOG {
            let _ = self.stream.shutdown(Shutdown::Both);
            return;
        }
        self.queued.fetch_add(line.len(), Ordering::Relaxed);
        let _ = self.lines.send((line, sockets));
    }
}

/// The longest line of a message of this kind, as the routes have it: a short list takes many
/// times its line in memory, and some are compared each with each.
fn longest(act: &Do) -> usize {
    let exit = |change: &Change| matches!(change, Change::AddExit(_) | Change::EditExit { .. });
    match act {
        Do::Restore(_) => MAX_LINE,
        // A provider's file of 256 KiB, whose line ends take two letters here.
        Do::Change(ask) if exit(&ask.change) => 1 << 20,
        _ => 256 << 10,
    }
}

/// Reads one line after the other until the other side goes away or sends what cannot be read.
fn read(stream: UnixStream, from: From, events: SyncSender<Event>) {
    thread::spawn(move || {
        let mut lines = BufReader::new(stream);
        loop {
            let mut line = Vec::new();
            let got = (&mut lines)
                .take(MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut line);
            if got.is_err() || line.pop() != Some(b'\n') {
                break;
            }
            let Ok(message) = serde_json::from_slice::<Message>(&line) else {
                break;
            };
            if line.len() > longest(&message.act) {
                break;
            }
            drop(line);
            if events.send(Event::Line(from, Box::new(message))).is_err() {
                return;
            }
        }
        let _ = events.send(Event::Gone(from));
    });
}

/// The names that these settings have the page answer to, beside any address and `localhost`.
fn names(server: &Server) -> impl Iterator<Item = &HostName> {
    server.address.iter().chain(server.certificate.name())
}

/// The addresses that the dashboard listens on for these settings. A kernel without IPv6 opens no
/// socket of it, not even the one that takes IPv4 too.
pub(super) fn addresses(server: &Server, inside: &[IpAddr], ipv6: bool) -> Vec<SocketAddr> {
    if !server.web {
        return Vec::new();
    }
    let port = server.listen.port();
    let loopback = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    let these = |inside: &[IpAddr]| {
        let all = loopback.iter().chain(inside);
        all.filter(|ip| ipv6 || ip.is_ipv4())
            .map(|ip| SocketAddr::new(*ip, port))
            .collect()
    };
    match (&server.certificate, server.reachable) {
        // Plain HTTP never faces strangers.
        (Certificate::Off(_), _) => these(&[]),
        (_, Reachable::Vpn) => these(inside),
        (_, Reachable::Anywhere) if !ipv6 && server.listen.ip() == Ipv6Addr::UNSPECIFIED => {
            vec![(Ipv4Addr::UNSPECIFIED, port).into()]
        }
        (_, Reachable::Anywhere) => vec![server.listen],
    }
}

/// Web's folder, which its group may enter, with what only web writes and the names' resolvers.
fn web_root() -> io::Result<()> {
    let (uid, group) = user(WEB_USER)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "there is no user wgrest"))?;
    let root = Path::new(WEB_ROOT);
    std::fs::create_dir_all(root.join("etc"))?;
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o750))?;
    std::os::unix::fs::chown(root, None, Some(group))?;
    for own in ["tls", "incoming"] {
        let folder = root.join(own);
        std::fs::create_dir_all(&folder)?;
        std::os::unix::fs::chown(folder, Some(uid), Some(group))?;
    }
    // Without it names are not looked up; the page is served all the same.
    if let Err(e) = std::fs::copy("/etc/resolv.conf", root.join("etc/resolv.conf")) {
        said("resolv.conf", e);
    }
    Ok(())
}

/// Whether something answers on this socket at all. A request without a good `Host`, or a line
/// that is not TLS, is turned away by web itself: the thread that asks here is not needed for it.
fn answers(address: SocketAddr) -> bool {
    let ask = || {
        let mut stream = TcpStream::connect_timeout(&address, ASK)?;
        stream.set_read_timeout(Some(ASK))?;
        stream.write_all(b"GET / HTTP/1.1\r\nHost: -\r\nConnection: close\r\n\r\n")?;
        stream.read(&mut [0])
    };
    let late = [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock];
    // Closed without a word is an answer too.
    !ask().is_err_and(|e| late.contains(&e.kind()))
}

/// Web's process and the sockets it was given.
#[derive(Default)]
struct Web {
    /// Which one it is since the start.
    number: u64,
    /// When it is asked next whether it answers; none while it is being asked.
    ask: Option<Instant>,
    child: Option<Child>,
    sockets: Vec<(SocketAddr, TcpListener)>,
    told: Option<Listen>,
    next: Option<Instant>,
    started: Option<Instant>,
    wait: u64,
}

impl Web {
    fn gone(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // One that ran for a while is started again at once; one that cannot run, not so often.
        let ran = self.started.map(|at| at.elapsed());
        if ran.is_some_and(|ran| ran > Duration::from_secs(60)) {
            self.wait = 0;
        }
        self.wait = (self.wait * 2).clamp(1, 60);
        self.next = Some(Instant::now() + Duration::from_secs(self.wait));
        self.told = None;
    }
}

impl Keeper {
    /// The connection that keeps a change, from a page that still answers afterwards: under its old
    /// name a wrong new one would be kept, and the page would be gone with it.
    pub(super) fn keeps_the_page(&self, via: Option<&Via>) -> Result<Option<u64>, Problem> {
        let connection = via.map(|v| v.connection);
        let host = via.and_then(|v| v.host.as_ref()).map(HostName::as_str);
        let (Some(pending), Some(host)) = (&self.pending, host) else {
            return Ok(connection);
        };
        let answers = host.parse::<IpAddr>().is_ok()
            || host.eq_ignore_ascii_case("localhost")
            || names(&pending.state.server).any(|n| n.as_str().eq_ignore_ascii_case(host));
        answers
            .then_some(connection)
            .ok_or_else(|| Code::ConfirmElsewhere.into())
    }

    /// Listens for the shell; only root reaches the socket.
    fn shell_socket(&self, path: &Path) -> io::Result<()> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let events = self.sender.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if events.send(Event::Shell(stream)).is_err() {
                    return;
                }
            }
        });
        Ok(())
    }

    /// Opens what is not open yet and says what web is to serve. A change that waits keeps the
    /// old sockets beside the new ones.
    fn listen(&mut self, web: &mut Web) -> Option<(Listen, Vec<TcpListener>)> {
        let (new, old) = (&self.want.server, &self.loaded.state.server);
        let networks = self.want.networks.iter().filter(|n| !n.stopped);
        let ranges: Vec<_> = networks
            .flat_map(|n| [Some(n.address4), n.address6])
            .flatten()
            .collect();
        let inside: Vec<_> = ranges.iter().map(|a| a.addr()).collect();
        let ipv6 = has_ipv6();
        let mut wanted = addresses(new, &inside, ipv6);
        // One web speaks HTTP or HTTPS: the old sockets are no way in for the other one, and
        // HTTP on them would face strangers.
        let http = |server: &Server| matches!(server.certificate, Certificate::Off(_));
        if http(new) == http(old) {
            let old = addresses(old, &inside, ipv6);
            wanted.extend(
                old.into_iter()
                    .filter(|a| !addresses(new, &inside, ipv6).contains(a)),
            );
        }
        web.sockets.retain(|(a, _)| wanted.contains(a));
        self.deaf.retain(|a, _| wanted.contains(a));
        let now = self.now().boot;
        for address in wanted {
            if web.sockets.iter().any(|(a, _)| *a == address) {
                continue;
            }
            match TcpListener::bind(address) {
                Ok(socket) => {
                    self.deaf.remove(&address);
                    web.sockets.push((address, socket));
                }
                // A port that the old socket of everything still holds comes at the next turn.
                Err(e) => {
                    let taken = e.kind() == io::ErrorKind::AddrInUse;
                    if let std::collections::btree_map::Entry::Vacant(new) =
                        self.deaf.entry(address)
                    {
                        new.insert((now, taken));
                        said(&address.to_string(), e);
                    }
                }
            }
        }
        // Who asked for another name has the page open under the old one.
        let mut names: Vec<_> = [new, old].into_iter().flat_map(names).cloned().collect();
        names.sort();
        names.dedup();
        let listen = Listen {
            sockets: web.sockets.iter().map(|(a, _)| *a).collect(),
            names,
            certificate: new.certificate.clone(),
            inside: ranges.iter().map(|a| a.network()).collect(),
            security_notice: new.security_notice,
        };
        // To have none is worth saying to a web that holds one: it is in the way of the next.
        let nothing = listen.sockets.is_empty() && web.told.is_none();
        if web.told.as_ref() == Some(&listen) || nothing {
            return None;
        }
        let handles: io::Result<Vec<_>> = web.sockets.iter().map(|(_, s)| s.try_clone()).collect();
        let handles = handles.map_err(|e| said("listen", e)).ok()?;
        web.told = Some(listen.clone());
        Some((listen, handles))
    }

    /// Starts web on one end of a socketpair; no name, argument or variable of ours goes with
    /// it, and it gives up root by itself.
    fn start_web(&self, number: u64) -> io::Result<(Child, Writer)> {
        web_root()?;
        let (ours, theirs) = UnixStream::pair()?;
        let child = Command::new(std::env::current_exe()?)
            .arg("web")
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .spawn()?;
        let writer = Writer::new(&ours)?;
        read(ours, From::Web(number), self.sender.clone());
        Ok((child, writer))
    }

    /// Serves for ever.
    pub fn run(parts: super::KeeperParts) -> ! {
        let socket = parts.socket.clone();
        let mut keeper = match Self::start(parts) {
            Ok(keeper) => keeper,
            Err(e) => {
                eprintln!("state: {} {e:?}", e.code());
                std::process::exit(1)
            }
        };
        for broken in &keeper.loaded.broken {
            eprintln!("{}:{} {}", broken.file, broken.line, broken.code);
        }
        for fault in keeper.apply_all() {
            eprintln!("{:?} {:?} {}", fault.step, fault.network, fault.code);
        }
        if let Some(path) = socket {
            if let Err(e) = keeper.shell_socket(&path) {
                said("keeper.sock", e);
            }
        }
        let mut writers = BTreeMap::new();
        let mut shells = 0;
        let mut web = Web::default();
        let mut told = None;
        loop {
            if told.is_none_or(|at: Instant| at.elapsed() >= TELL) {
                told = Some(Instant::now());
                // It serves, and it lives while this loop turns. Said again soon, so one that is
                // lost does no harm.
                let _ = sys::notify("READY=1\nWATCHDOG=1");
            }
            keeper.mind_web(&mut web, &mut writers);
            match keeper.events.recv_timeout(Duration::from_millis(500)) {
                Ok(Event::Shell(stream)) => {
                    shells += 1;
                    let from = From::Shell(shells);
                    match Writer::new(&stream) {
                        Ok(writer) => {
                            writers.insert(from, writer);
                            read(stream, from, keeper.sender.clone());
                        }
                        Err(e) => said("shell", e),
                    }
                }
                Ok(Event::Gone(from) | Event::Alive(from, false)) => {
                    keeper.gone(from);
                    writers.remove(&from);
                    if from == From::Web(web.number) && web.child.is_some() {
                        web.gone();
                    }
                }
                Ok(Event::Alive(from, true)) => {
                    if from == From::Web(web.number) {
                        web.ask = Some(Instant::now() + ASK);
                    }
                }
                Ok(event) => keeper.happened(event),
                Err(_) => keeper.asked_only = false,
            }
            keeper.tick();
            while let Some((to, reply)) = keeper.out.pop_front() {
                if let Some(writer) = writers.get(&to) {
                    writer.send(&reply, Vec::new());
                }
            }
            // In a container the keeper is process 1 and collects what others left.
            if std::process::id() == 1 {
                let mut own = supervise::children();
                own.extend(web.child.as_ref().map(Child::id));
                sys::collect_orphans(&own);
            }
        }
    }

    /// Starts, tells, asks and ends web. Tunnels stand without it.
    fn mind_web(&mut self, web: &mut Web, writers: &mut BTreeMap<From, Writer>) {
        if !self.want.server.web {
            if web.child.is_some() {
                writers.remove(&From::Web(web.number));
                self.gone(From::Web(web.number));
                web.gone();
            }
            web.sockets.clear();
            self.deaf.clear();
            return;
        }
        let due = web.next.is_none_or(|at| Instant::now() >= at);
        if web.child.is_none() && due {
            web.number += 1;
            web.started = Some(Instant::now());
            match self.start_web(web.number) {
                Ok((child, writer)) => {
                    web.child = Some(child);
                    web.ask = Some(Instant::now() + ASK);
                    writers.insert(From::Web(web.number), writer);
                }
                Err(e) => {
                    said("web", e);
                    web.gone();
                }
            }
        }
        let from = From::Web(web.number);
        let Some(writer) = writers.get(&from) else {
            return;
        };
        if let Some((listen, sockets)) = self.listen(web) {
            let reply = Answer::Listen(listen);
            writer.send(&Reply { id: 0, reply }, sockets);
        }
        let first = web.sockets.first().map(|(address, _)| *address);
        if let Some(address) = first.filter(|_| web.ask.is_some_and(|at| Instant::now() >= at)) {
            web.ask = None;
            let events = self.sender.clone();
            thread::spawn(move || {
                let _ = events.send(Event::Alive(from, answers(address)));
            });
        }
    }
}

#[cfg(test)]
mod tests;

//! Children, the terminal and the socket for pings: what later parts need of the system.

use std::collections::BTreeSet;
use std::io;
use std::net::UdpSocket;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::check;

/// The children that `run` waits for itself.
static RUNNING: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

pub(super) fn running() -> MutexGuard<'static, BTreeSet<u32>> {
    RUNNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes a child off the list when `run` is done with it.
pub(super) struct Ours(pub(super) u32);

impl Drop for Ours {
    fn drop(&mut self) {
        running().remove(&self.0);
    }
}

/// Whether `no_huge_pages` changed this process, and so what it starts.
static NO_HUGE_PAGES: AtomicBool = AtomicBool::new(false);

/// No huge pages for this process: where the kernel gives them to every program, each of ours
/// held 2 MB more than it uses. A kernel that does not know this is left as it is.
pub fn no_huge_pages() {
    #[cfg(target_os = "linux")]
    {
        let (one, zero) = (1 as libc::c_ulong, 0 as libc::c_ulong);
        // SAFETY: these prctls take plain numbers. One that is off already stays somebody else's.
        let ours = unsafe {
            libc::prctl(libc::PR_GET_THP_DISABLE, zero, zero, zero, zero) == 0
                && libc::prctl(libc::PR_SET_THP_DISABLE, one, zero, zero, zero) == 0
        };
        NO_HUGE_PAGES.fetch_or(ours, Ordering::Relaxed);
    }
}

/// The setting goes over fork and exec, so another program that we start gets back what
/// `no_huge_pages` found.
pub fn huge_pages_as_found(command: &mut Command) -> &mut Command {
    #[cfg(target_os = "linux")]
    if NO_HUGE_PAGES.load(Ordering::Relaxed) {
        // SAFETY: between fork and exec only prctl is called, a plain system call.
        unsafe {
            command.pre_exec(|| {
                let zero = 0 as libc::c_ulong;
                libc::prctl(libc::PR_SET_THP_DISABLE, zero, zero, zero, zero);
                Ok(())
            });
        }
    }
    command
}

/// Asks a child to end with SIGTERM, so that it takes away what it made; `Child::kill` is
/// SIGKILL. A child that has ended already is left alone. Wait for it as usual.
pub fn terminate(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        return Ok(());
    }
    // SAFETY: kill takes no pointers; the child is not waited for, so its number is its own.
    check(unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) }).map(drop)
}

/// Whether a child has ended and waits to be collected.
fn one_has_ended() -> bool {
    // SAFETY: all zeros is a valid siginfo_t, which the call fills.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let look = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: the pointer is to a value that lives through the call; WNOWAIT leaves the child.
    let done = unsafe { libc::waitid(libc::P_ALL, 0, &mut info, look) };
    // SAFETY: the number of the child, or the zero it was left at.
    done == 0 && unsafe { info.si_pid() } != 0
}

/// As process 1 of a container: collects the ended processes that were left to us. Those that
/// `run` waits for, and those of `keep`, whose owner waits for them, stay. None off Linux.
pub fn collect_orphans(keep: &[u32]) -> Vec<(u32, ExitStatus)> {
    // Every turn of the keeper comes here: to read all of /proc only when somebody has ended.
    if !one_has_ended() {
        return Vec::new();
    }
    let ours = running();
    let me = std::process::id();
    let mut ended = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        if ours.contains(&pid) || keep.contains(&pid) {
            continue;
        }
        let stat = std::fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
        // "pid (name) state parent ..."; the name may hold anything, so look behind it.
        let mut after = stat.rsplit_once(')').map_or("", |p| p.1).split_whitespace();
        if after.next() != Some("Z") || after.next().and_then(|p| p.parse().ok()) != Some(me) {
            continue;
        }
        let mut status = 0;
        // SAFETY: the pointer is to a number that lives through the call.
        let got = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if got == pid as libc::pid_t {
            ended.push((pid, ExitStatus::from_raw(status)));
        }
    }
    ended
}

/// Switches the echo of the terminal on standard input, for typing a passphrase. An error
/// without a terminal.
pub fn echo(on: bool) -> io::Result<()> {
    // SAFETY: all zeros is a valid termios, which the next call fills.
    let mut terminal: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer is to a termios that lives through the call.
    check(unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut terminal) })?;
    if on {
        terminal.c_lflag |= libc::ECHO;
    } else {
        terminal.c_lflag &= !libc::ECHO;
    }
    // SAFETY: as above; the call only reads it.
    check(unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &terminal) }).map(drop)
}

/// A raw ICMP socket, for root, whose packets are never fragmented: a ping that is too large is
/// lost or refused. What it receives of IPv4 starts with the IP header. Send to port 0.
pub fn ping_socket(v6: bool) -> io::Result<UdpSocket> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let (family, protocol, level, option, value) = if v6 {
            (
                libc::AF_INET6,
                libc::IPPROTO_ICMPV6,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_PROBE,
            )
        } else {
            (
                libc::AF_INET,
                libc::IPPROTO_ICMP,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_PROBE,
            )
        };
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        // SAFETY: socket takes plain numbers.
        let fd = check(unsafe { libc::socket(family, kind, protocol) })?;
        // SAFETY: the descriptor was just made and nothing else owns it.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let size = std::mem::size_of_val(&value) as libc::socklen_t;
        // SAFETY: the pointer and size describe `value`, which lives through the call.
        check(unsafe {
            let value = std::ptr::from_ref(&value).cast();
            libc::setsockopt(socket.as_raw_fd(), level, option, value, size)
        })?;
        Ok(UdpSocket::from(socket))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = v6;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Puts the calling thread behind all other work: nice 19, which on Linux is a thread's own.
pub fn stand_behind() {
    // SAFETY: plain numbers; 0 is the calling thread, and lowering itself needs no right.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
}

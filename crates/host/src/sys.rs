//! Every call to the system that needs `unsafe`, and the one place that starts a host program.
#![deny(missing_docs)]

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

mod calls;

pub use calls::{
    collect_orphans, echo, huge_pages_as_found, no_huge_pages, ping_socket, stand_behind, terminate,
};

/// How long a host program may run.
pub const PROGRAM_TIMEOUT: Duration = Duration::from_secs(10);
/// How much of a program's output is kept.
const OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;
/// How many handles one line may carry.
pub const MAX_HANDLES: usize = 64;

/// One pass of the routine: a program that hung in it is not started again.
#[derive(Debug, Default)]
pub struct Pass {
    hung: HashSet<String>,
}

/// What a program gave back.
#[derive(Debug)]
pub struct Output {
    /// How it ended.
    pub status: ExitStatus,
    /// Its standard output, cut at 4 MiB.
    pub stdout: Vec<u8>,
    /// Its standard error, cut at 4 MiB.
    pub stderr: Vec<u8>,
}

/// Why a program gave nothing back.
#[derive(Debug)]
pub enum RunError {
    /// It could not be started.
    Start(io::Error),
    /// It ran longer than 10 s, now or earlier in this pass, and was killed.
    Hung,
}

/// Starts a host program with arguments and input, never a shell, and kills it after 10 s.
pub fn run(
    pass: &mut Pass,
    program: &str,
    args: &[&str],
    input: &[u8],
) -> Result<Output, RunError> {
    run_within(PROGRAM_TIMEOUT, pass, program, args, input)
}

fn run_within(
    limit: Duration,
    pass: &mut Pass,
    program: &str,
    args: &[&str],
    input: &[u8],
) -> Result<Output, RunError> {
    if pass.hung.contains(program) {
        return Err(RunError::Hung);
    }
    let deadline = Instant::now() + limit;
    // Held over the start, so that `collect_orphans` never takes this child for an orphan.
    let mut ours = calls::running();
    let mut child = huge_pages_as_found(&mut Command::new(program))
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Its own group, so that what it starts dies with it.
        .process_group(0)
        .spawn()
        .map_err(RunError::Start)?;
    ours.insert(child.id());
    drop(ours);
    let _ours = calls::Ours(child.id());
    if let Some(mut pipe) = child.stdin.take() {
        let input = input.to_vec();
        // A program that does not read all of it is judged by its status.
        thread::spawn(move || pipe.write_all(&input));
    }
    let stdout = child.stdout.take().map(collect);
    let stderr = child.stderr.take().map(collect);
    let group = child.id() as libc::pid_t;
    let kill = || {
        // SAFETY: kill takes no pointers; the group is the one made for this child.
        unsafe { libc::kill(-group, libc::SIGKILL) };
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            _ => {
                kill();
                // Killed, so this returns at once.
                let _ = child.wait();
                pass.hung.insert(program.to_owned());
                return Err(RunError::Hung);
            }
        }
    };
    let finish = |reader: Option<mpsc::Receiver<Vec<u8>>>| {
        let left = deadline.saturating_duration_since(Instant::now());
        reader.map_or(Ok(Vec::new()), |r| r.recv_timeout(left))
    };
    match (finish(stdout), finish(stderr)) {
        (Ok(stdout), Ok(stderr)) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        // Something it started still holds a pipe.
        _ => {
            kill();
            pass.hung.insert(program.to_owned());
            Err(RunError::Hung)
        }
    }
}

fn collect(pipe: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut pipe = pipe;
        let mut kept = Vec::new();
        // What was read before an error is still worth showing.
        let _ = (&mut pipe).take(OUTPUT_LIMIT).read_to_end(&mut kept);
        let _ = io::copy(&mut pipe, &mut io::sink());
        let _ = sender.send(kept);
    });
    receiver
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Takes the lock file, or returns none if another process holds it. It is held until the file
/// is dropped.
pub fn try_lock(path: &Path) -> io::Result<Option<File>> {
    lock_file(path, libc::LOCK_EX | libc::LOCK_NB)
}

/// Takes the lock file, waiting for its holder.
pub fn lock(path: &Path) -> io::Result<Option<File>> {
    lock_file(path, libc::LOCK_EX)
}

fn lock_file(path: &Path, how: libc::c_int) -> io::Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)?;
    loop {
        // SAFETY: the descriptor belongs to `file`, which outlives the call.
        match check(unsafe { libc::flock(file.as_raw_fd(), how) }) {
            Ok(_) => return Ok(Some(file)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        }
    }
}

/// Whether this process is root.
pub fn is_root() -> bool {
    // SAFETY: geteuid takes nothing and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Gives up root for good: `root` becomes the only folder, then the user and group are set.
/// The process must have one thread.
pub fn confine(root: &Path, uid: u32, gid: u32) -> io::Result<()> {
    if uid == 0 || gid == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    std::os::unix::fs::chroot(root)?;
    std::env::set_current_dir("/")?;
    // SAFETY: a count of zero means the list is not read.
    check(unsafe { libc::setgroups(0, std::ptr::null()) })?;
    // SAFETY: setgid and setuid take plain numbers.
    check(unsafe { libc::setgid(gid) })?;
    // SAFETY: as above.
    check(unsafe { libc::setuid(uid) })?;
    #[cfg(target_os = "linux")]
    // SAFETY: this prctl takes plain numbers.
    check(unsafe {
        let (one, zero) = (1 as libc::c_ulong, 0 as libc::c_ulong);
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, zero, zero, zero)
    })?;
    Ok(())
}

/// Time since boot, which counts sleep and which no clock change moves.
pub fn boot_time() -> io::Result<Duration> {
    #[cfg(target_os = "linux")]
    let clock = libc::CLOCK_BOOTTIME;
    #[cfg(not(target_os = "linux"))]
    let clock = libc::CLOCK_MONOTONIC;
    time_of(clock)
}

/// Time since boot without sleep: the clock of systemd's `...Monotonic` times.
pub fn monotonic_time() -> io::Result<Duration> {
    time_of(libc::CLOCK_MONOTONIC)
}

fn time_of(clock: libc::clockid_t) -> io::Result<Duration> {
    // SAFETY: all zeros is a valid timespec.
    let mut spec: libc::timespec = unsafe { mem::zeroed() };
    // SAFETY: the pointer is to a timespec that lives through the call.
    check(unsafe { libc::clock_gettime(clock, &mut spec) })?;
    Ok(Duration::new(spec.tv_sec as u64, spec.tv_nsec as u32))
}

/// Whether the kernel calls the wall clock synchronised. False where that cannot be asked.
pub fn clock_synchronised() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: all zeros is a valid timex, and with `modes` 0 it only reads.
        let mut time: libc::timex = unsafe { mem::zeroed() };
        // SAFETY: the pointer is to a timex that lives through the call.
        let state = unsafe { libc::adjtimex(&mut time) };
        state >= 0 && state != libc::TIME_ERROR
    }
    #[cfg(not(target_os = "linux"))]
    false
}

/// Free and total bytes of the file system that holds `path`.
pub fn space(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: all zeros is a valid statvfs.
    let mut stats: libc::statvfs = unsafe { mem::zeroed() };
    // SAFETY: a terminated string and a struct that live through the call.
    check(unsafe { libc::statvfs(path.as_ptr(), &mut stats) })?;
    #[allow(clippy::unnecessary_cast)] // the fields are narrower on some targets
    let unit = stats.f_frsize as u64;
    #[allow(clippy::unnecessary_cast)]
    let (free, total) = (stats.f_bavail as u64, stats.f_blocks as u64);
    Ok((free.saturating_mul(unit), total.saturating_mul(unit)))
}

/// Sends every packet of the socket through this interface, whatever the routes say.
pub fn bind_to_device(socket: &impl AsRawFd, interface: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: the pointer and length describe `interface`, which outlives the call.
        check(unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                interface.as_ptr().cast(),
                interface.len() as libc::socklen_t,
            )
        })
        .map(drop)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket.as_raw_fd(), interface);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Ends the process on SIGTERM and SIGINT, which process 1 of a container would ignore.
/// Nothing is lost: tunnels live in the kernel and a cut save ends in the old or the new state.
pub fn exit_on_term() -> io::Result<()> {
    extern "C" fn quit(_: libc::c_int) {
        // SAFETY: _exit is safe to call from a signal handler.
        unsafe { libc::_exit(0) }
    }
    // A coverage build leaves by `exit`, which writes what was counted; no release does. That call
    // can lock up in a signal handler, so there the handler only says it, and a thread leaves.
    static ASKED: AtomicBool = AtomicBool::new(false);
    extern "C" fn ask(_: libc::c_int) {
        ASKED.store(true, Ordering::Relaxed);
    }
    #[allow(unexpected_cfgs)]
    let handler = if cfg!(coverage) {
        thread::spawn(|| loop {
            if ASKED.load(Ordering::Relaxed) {
                std::process::exit(0);
            }
            thread::sleep(Duration::from_millis(20));
        });
        ask
    } else {
        quit as extern "C" fn(libc::c_int)
    };
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: all zeros is a valid sigaction with an empty mask and no flags.
        let mut action: libc::sigaction = unsafe { mem::zeroed() };
        action.sa_sigaction = handler as *const () as libc::sighandler_t;
        // SAFETY: the handler only calls _exit or sets a flag; the old action is not wanted.
        check(unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) })?;
    }
    Ok(())
}

// Room for the header of one control message and MAX_HANDLES descriptors, aligned for it.
#[repr(C, align(8))]
struct Control([u8; 272]);

/// Writes `bytes` and passes the handles with them. Returns how many bytes went; the handles go
/// with the first of them.
pub fn send_with_handles(
    stream: &UnixStream,
    bytes: &[u8],
    handles: &[RawFd],
) -> io::Result<usize> {
    if bytes.is_empty() || handles.len() > MAX_HANDLES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut control = Control([0; 272]);
    let mut part = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: all zeros is a valid msghdr.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &mut part;
    message.msg_iovlen = 1;
    if !handles.is_empty() {
        let size = mem::size_of_val(handles) as libc::c_uint;
        message.msg_control = control.0.as_mut_ptr().cast();
        // SAFETY: CMSG_SPACE only computes; at most 64 descriptors fit in the 272 bytes.
        message.msg_controllen = unsafe { libc::CMSG_SPACE(size) } as _;
        // SAFETY: the control buffer is set, aligned and large enough for one header.
        let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
        if header.is_null() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: the header and its data lie inside the control buffer.
        unsafe {
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size) as _;
            std::ptr::copy_nonoverlapping(
                handles.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(header),
                size as usize,
            );
        }
    }
    // SAFETY: every pointer in `message` is to a local that lives through the call; the data is
    // only read.
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &message, 0) };
    usize::try_from(sent).map_err(|_| io::Error::last_os_error())
}

/// Reads bytes and the handles that came with them, which are closed on exec.
pub fn receive_with_handles(
    stream: &UnixStream,
    buffer: &mut [u8],
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut control = Control([0; 272]);
    let mut part = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: all zeros is a valid msghdr.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &mut part;
    message.msg_iovlen = 1;
    message.msg_control = control.0.as_mut_ptr().cast();
    message.msg_controllen = control.0.len() as _;
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    // SAFETY: every pointer in `message` is to a buffer that lives through the call.
    let got = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, flags) };
    let got = usize::try_from(got).map_err(|_| io::Error::last_os_error())?;
    let mut handles = Vec::new();
    // SAFETY: the kernel filled `message`; the macros walk only what it wrote.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&message) };
    while !header.is_null() {
        // SAFETY: a non-null header from the macros is inside the buffer and complete.
        let (level, kind, length) = unsafe {
            let h = &*header;
            (h.cmsg_level, h.cmsg_type, h.cmsg_len as usize)
        };
        if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
            // SAFETY: CMSG_LEN and CMSG_DATA only compute from a valid header.
            let (empty, data) = unsafe { (libc::CMSG_LEN(0) as usize, libc::CMSG_DATA(header)) };
            let count = length.saturating_sub(empty) / mem::size_of::<RawFd>();
            for n in 0..count {
                // SAFETY: descriptor `n` lies inside this message; it may be unaligned. The
                // kernel made it for us, so we own it.
                handles.push(unsafe {
                    OwnedFd::from_raw_fd(data.cast::<RawFd>().add(n).read_unaligned())
                });
            }
        }
        // SAFETY: as for the first header.
        header = unsafe { libc::CMSG_NXTHDR(&message, header) };
    }
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        // Some were lost; dropping the list closes the rest.
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((got, handles))
}

/// Tells the service manager how the program is, if it asked to be told: `READY=1` once it
/// serves, `WATCHDOG=1` while it lives.
pub fn notify(state: &str) -> io::Result<()> {
    match std::env::var_os("NOTIFY_SOCKET") {
        Some(socket) => notify_at(&socket, state),
        None => Ok(()),
    }
}

fn notify_at(socket: &std::ffi::OsStr, state: &str) -> io::Result<()> {
    let sender = UnixDatagram::unbound()?;
    // A manager that does not read must not hold up who tells it.
    sender.set_nonblocking(true)?;
    // A name that starts with `@` has no file: systemd's way to say abstract.
    #[cfg(target_os = "linux")]
    if let Some(name) = std::os::unix::ffi::OsStrExt::as_bytes(socket).strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt;
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
        return sender.send_to_addr(state.as_bytes(), &address).map(drop);
    }
    sender
        .send_to(state.as_bytes(), Path::new(socket))
        .map(drop)
}

/// What is typed into the terminal is not shown while this lives.
pub struct Hidden {
    fd: RawFd,
    was: libc::termios,
}

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hidden")
    }
}

/// Switches the echo of the terminal `fd` off; none if it is not a terminal. The end of the
/// line still shows.
// ponytail: a Ctrl-C while it is off leaves it to the login shell to switch it on again.
pub fn hide_typing(fd: RawFd) -> Option<Hidden> {
    // SAFETY: all zeros is a valid termios, filled by the call.
    let mut was: libc::termios = unsafe { mem::zeroed() };
    // SAFETY: the pointer is to a termios that lives through the call.
    check(unsafe { libc::tcgetattr(fd, &mut was) }).ok()?;
    let mut quiet = was;
    quiet.c_lflag &= !libc::ECHO;
    quiet.c_lflag |= libc::ECHONL;
    // SAFETY: as above; the call only reads it.
    check(unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) }).ok()?;
    Some(Hidden { fd, was })
}

impl Drop for Hidden {
    fn drop(&mut self) {
        // SAFETY: the settings are those that were read from the same descriptor.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.was) };
    }
}

#[cfg(test)]
mod tests;

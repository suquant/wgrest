use super::*;
use std::os::fd::AsFd;
use std::process::Command;

#[test]
fn a_program_gets_arguments_and_input_and_no_shell() {
    let mut pass = Pass::default();
    let out = run(&mut pass, "cat", &[], b"a; rm -rf x\n").unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"a; rm -rf x\n");
    let out = run(&mut pass, "printf", &["%s", "$HOME `id`"], b"").unwrap();
    assert_eq!(out.stdout, b"$HOME `id`");
    let none = run(&mut pass, "wgrest-no-such-program", &[], b"");
    assert!(matches!(none, Err(RunError::Start(_))));
}

#[test]
fn more_output_and_input_than_a_pipe_holds() {
    let input = vec![b'x'; 1 << 20];
    let out = run(&mut Pass::default(), "cat", &[], &input).unwrap();
    assert_eq!(out.stdout.len(), input.len());
}

#[test]
fn a_hung_program_is_killed_and_not_started_again() {
    let mut pass = Pass::default();
    let limit = Duration::from_millis(200);
    let started = Instant::now();
    let first = run_within(limit, &mut pass, "sleep", &["30"], b"");
    assert!(matches!(first, Err(RunError::Hung)));
    let again = run(&mut pass, "sleep", &["0"], b"");
    assert!(matches!(again, Err(RunError::Hung)));
    assert!(started.elapsed() < Duration::from_secs(5));
    // The next pass tries again.
    assert!(run(&mut Pass::default(), "sleep", &["0"], b"").is_ok());
}

#[test]
fn a_child_that_keeps_the_pipe_does_not_hold_us() {
    let started = Instant::now();
    let limit = Duration::from_millis(300);
    let out = run_within(
        limit,
        &mut Pass::default(),
        "sh",
        &["-c", "sleep 30 &"],
        b"",
    );
    assert!(matches!(out, Err(RunError::Hung)));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_lock_is_held_until_dropped() {
    let path = std::env::temp_dir().join(format!("wgrest-lock-{}", std::process::id()));
    let held = try_lock(&path).unwrap().unwrap();
    assert!(try_lock(&path).unwrap().is_none());
    drop(held);
    // A program that another test starts holds a copy of the descriptor until its exec.
    let free = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        try_lock(&path).unwrap().is_some()
    });
    assert!(free);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn handles_go_across_a_socket() {
    let (a, b) = UnixStream::pair().unwrap();
    let (mut c, d) = UnixStream::pair().unwrap();
    let fd = d.as_fd().as_raw_fd();
    assert_eq!(send_with_handles(&a, b"line\n", &[fd, fd]).unwrap(), 5);
    drop(d);
    let mut buffer = [0; 64];
    let (got, handles) = receive_with_handles(&b, &mut buffer).unwrap();
    assert_eq!((&buffer[..got], handles.len()), (&b"line\n"[..], 2));
    let mut passed = UnixStream::from(handles.into_iter().next().unwrap());
    passed.write_all(b"hi").unwrap();
    let mut two = [0; 2];
    c.read_exact(&mut two).unwrap();
    assert_eq!(&two, b"hi");
    assert!(send_with_handles(&a, b"x", &[fd; MAX_HANDLES + 1]).is_err());
}

#[test]
fn the_machine_answers() {
    assert!(boot_time().unwrap() > Duration::ZERO);
    let (free, total) = space(Path::new("/")).unwrap();
    assert!(free <= total && total > 0);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    // Without root or off Linux this is refused; it must not crash.
    let _ = bind_to_device(&socket, "lo");
    assert!(confine(Path::new("/"), 0, 0).is_err());
}

// "Only through the VPN" with eight networks listens on 18 sockets.
#[test]
fn eighteen_sockets_go_in_one_line() {
    let (a, b) = UnixStream::pair().unwrap();
    let fd = a.as_fd().as_raw_fd();
    assert_eq!(send_with_handles(&a, b"x\n", &[fd; 18]).unwrap(), 2);
    let (_, handles) = receive_with_handles(&b, &mut [0; 8]).unwrap();
    assert_eq!(handles.len(), 18);
}

// One test, since `collect_orphans` looks at every child of this process.
#[test]
fn a_child_is_asked_to_end_and_only_an_orphan_is_collected() {
    use std::os::unix::process::ExitStatusExt;
    let mut kept = Command::new("sleep").arg("30").spawn().unwrap();
    terminate(&mut kept).unwrap();
    // As if a process had been left to us: nobody waits for it.
    let orphan = Command::new("true").spawn().unwrap().id();
    std::thread::sleep(Duration::from_millis(300));
    let collected = collect_orphans(&[kept.id()]);
    let found = collected.iter().any(|(pid, _)| *pid == orphan);
    assert_eq!(found, cfg!(target_os = "linux"), "{collected:?}");
    assert_eq!(kept.wait().unwrap().signal(), Some(libc::SIGTERM));
    terminate(&mut kept).unwrap();
}

#[test]
fn a_ping_comes_back_and_without_a_terminal_there_is_no_echo_to_switch() {
    use std::io::IsTerminal;
    if !io::stdin().is_terminal() {
        assert!(echo(false).is_err());
    }
    if !(cfg!(target_os = "linux") && is_root()) {
        return;
    }
    for (v6, to, ask, answer) in [
        (false, "127.0.0.1:0", 8u8, 0u8),
        (true, "[::1]:0", 128, 129),
    ] {
        let socket = ping_socket(v6).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        // Type, code, checksum, identifier, sequence; the kernel sums ICMPv6 itself.
        let mut ping = [ask, 0, 0, 0, 0x77, 0x67, 0, 1];
        if !v6 {
            let sum = !(0x0800u16 + 0x7767 + 1);
            ping[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        socket.send_to(&ping, to).unwrap();
        let mut got = [0; 128];
        // The request itself is seen first on loopback.
        let answered = (0..4).any(|_| {
            let length = socket.recv(&mut got).unwrap();
            let start = if v6 { 0 } else { usize::from(got[0] & 15) * 4 };
            got[start..length].first() == Some(&answer)
        });
        assert!(answered, "v6: {v6}");
    }
}

#[test]
fn the_service_manager_hears_what_is_said() {
    let folder = std::env::temp_dir().join(format!("wgrest-notify-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("socket");
    let _ = std::fs::remove_file(&path);
    let socket = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    notify_at(path.as_os_str(), "READY=1").unwrap();
    let mut got = [0; 32];
    let length = socket.recv(&mut got).unwrap();
    assert_eq!(&got[..length], b"READY=1");
    std::fs::remove_dir_all(folder).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_name_that_starts_with_at_is_an_abstract_one() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let name = format!("wgrest-notify-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let socket = UnixDatagram::bind_addr(&address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    notify_at(format!("@{name}").as_ref(), "WATCHDOG=1").unwrap();
    let mut got = [0; 32];
    let length = socket.recv(&mut got).unwrap();
    assert_eq!(&got[..length], b"WATCHDOG=1");
}

fn echoes(fd: RawFd) -> bool {
    // SAFETY: all zeros is a valid termios, filled by the call.
    let mut now: libc::termios = unsafe { mem::zeroed() };
    // SAFETY: the pointer is to a termios that lives through the call.
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut now) }, 0);
    now.c_lflag & libc::ECHO != 0
}

#[test]
fn a_terminal_does_not_show_what_is_typed_while_it_is_hidden() {
    let (mut leader, mut follower) = (0, 0);
    // SAFETY: two numbers to write to; the rest may be null.
    let made = unsafe {
        libc::openpty(
            &mut leader,
            &mut follower,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(made, 0);
    // SAFETY: openpty made both for us.
    let (_leader, follower) =
        unsafe { (OwnedFd::from_raw_fd(leader), OwnedFd::from_raw_fd(follower)) };
    let fd = follower.as_raw_fd();
    assert!(echoes(fd));
    let hidden = hide_typing(fd).expect("a terminal");
    assert!(!echoes(fd));
    drop(hidden);
    assert!(echoes(fd));
    let file = File::open("/dev/null").unwrap();
    assert!(hide_typing(file.as_raw_fd()).is_none());
}

#[test]
fn a_thread_that_stands_behind_takes_no_processor_from_the_others() {
    let nice = || {
        // SAFETY: it only reads, of the calling thread.
        unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) }
    };
    let before = nice();
    let behind = std::thread::spawn(move || {
        super::stand_behind();
        nice()
    });
    assert_eq!(behind.join().unwrap(), 19);
    assert_eq!(nice(), before);
}

#[test]
#[cfg(target_os = "linux")]
fn no_huge_pages_for_us_and_what_we_start_is_as_before() {
    let line = |status: &[u8]| {
        let status = String::from_utf8_lossy(status);
        let found = status.lines().find(|l| l.starts_with("THP_enabled"));
        found.map(str::to_owned)
    };
    let own = || line(&std::fs::read("/proc/self/status").unwrap());
    let started = || {
        let out = run(&mut Pass::default(), "cat", &["/proc/self/status"], b"");
        line(&out.unwrap().stdout)
    };
    let before = started();
    // A kernel built without huge pages says 0 whatever is asked.
    no_huge_pages();
    assert_eq!(own().unwrap().split_whitespace().last(), Some("0"));
    assert_eq!(started(), before);
    // And without giving it back it would go over to the program.
    let kept = Command::new("cat")
        .arg("/proc/self/status")
        .output()
        .unwrap();
    assert_eq!(line(&kept.stdout), own());
}

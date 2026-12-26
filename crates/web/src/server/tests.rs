//! The server on a real loopback socket, with a thread that plays the keeper. What each route
//! sends and answers is tried whole against `fake-keeper` in `tests/http/`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use wgrest_core::code::Code;
use wgrest_core::model::{Certificate, Change, Secret};
use wgrest_core::wire::{
    Answer, Auth, Do, Document, Hello, Message, Problem, Read as Asked, Reply, Session,
};

use super::*;
use crate::assets::Files;
use crate::routes::ROUTES;

const PAGE: Files = &[
    ("index.html", b"app"),
    ("login/index.html", b"login"),
    ("setup/index.html", b"setup"),
    ("welcome/index.html", b"welcome"),
    ("_next/static/a.js", b"private"),
    ("_next/static/door.js", b"public"),
];
const PUBLIC: &str =
    r#"["login/index.html","setup/index.html","welcome/index.html","_next/static/door.js"]"#;

struct Server {
    at: SocketAddr,
    app: Arc<App>,
    asked: mpsc::Receiver<Message>,
    /// The keeper's end, to push documents or to go away.
    keeper: UnixStream,
}

fn receive(
    mut stream: &UnixStream,
    buffer: &mut [u8],
) -> io::Result<(usize, Vec<std::os::fd::OwnedFd>)> {
    Ok((stream.read(buffer)?, Vec::new()))
}

fn answer(act: &Do) -> Answer {
    match act {
        Do::Hello => Answer::Hello(Hello {
            version: "3.0.0".into(),
            build: "test".into(),
            max_line: 1,
            certificate: Certificate::Own,
        }),
        Do::Page(ask) => Answer::Page(ask.cookie.expose() == "good"),
        Do::Read(Asked::Live) | Do::Watch(_) => Answer::Doc(Document::Live(Box::default())),
        Do::Logout | Do::Unwatch(_) | Do::SetPassword(_) => Answer::Done,
        Do::Welcome(_) => Answer::Session(Session {
            session: Secret::new("s".into()),
            cookie: Secret::new("c".into()),
            until: 0,
        }),
        Do::Read(Asked::Report) => Answer::Doc(Document::Report("x".repeat(3 << 20))),
        // The one risky change here.
        Do::Change(ask) if matches!(ask.change, Change::Stop(_)) => serde_json::from_str(
            r#"{"written":{"revision":"9c1f03aa52d07be4","confirm":{"id":1,"until":2},"faults":[]}}"#,
        )
        .unwrap(),
        _ => Answer::Error(Problem::from(Code::NameTaken)),
    }
}

fn line(id: u64, reply: Answer) -> String {
    serde_json::to_string(&Reply { id, reply }).unwrap() + "\n"
}

/// A server that answers as `config` says.
fn server_with(config: Config) -> Server {
    let (web, keeper) = UnixStream::pair().unwrap();
    let (tell, asked) = mpsc::channel();
    let ours = keeper.try_clone().unwrap();
    thread::spawn(move || {
        let mut writer = keeper.try_clone().unwrap();
        for read in BufReader::new(keeper).lines() {
            let Ok(read) = read else { return };
            let message: Message = serde_json::from_str(&read).unwrap();
            if matches!(&message.auth, Some(Auth::Token(t)) if t.expose() == "wgr_unanswered") {
                continue;
            }
            let said = line(message.id, answer(&message.act));
            let _ = tell.send(message);
            if writer.write_all(said.as_bytes()).is_err() {
                return;
            }
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let (link, _listens) = KeeperLink::start(web, receive, || {}).unwrap();
    let app = Arc::new(App::new(link, config, Site::new(PAGE, PUBLIC)));
    let serving = app.clone();
    thread::spawn(move || serve(vec![listener], serving));
    Server {
        at,
        app,
        asked,
        keeper: ours,
    }
}

/// Behind a proxy, as `Certificate = off vpn.example.net` has it.
fn server() -> Server {
    server_with(Config {
        names: vec!["vpn.example.net".parse().unwrap()],
        proxied: true,
        ..Config::default()
    })
}

/// Status, headers in lower case and body of an answer read to its end.
fn parsed(answer: &str) -> (u16, String, String) {
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_owned())
}

impl Server {
    fn send(&self, head: &str, headers: &[&str], body: &str, last: &str) -> TcpStream {
        let mut stream = TcpStream::connect(self.at).unwrap();
        let mut request = format!("{head} HTTP/1.1\r\nConnection: {last}\r\n");
        for header in headers {
            request.push_str(header);
            request.push_str("\r\n");
        }
        write!(
            stream,
            "{request}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        stream
    }

    fn ask(&self, head: &str, headers: &[&str], body: &str) -> (u16, String, String) {
        let mut stream = self.send(head, headers, body, "close");
        // A stream that should have been refused must not hold the test for ever.
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut answer = String::new();
        // A server that answers before it has read everything may reset the connection.
        let _ = stream.read_to_string(&mut answer);
        parsed(&answer)
    }

    fn get(&self, path: &str, more: &[&str]) -> (u16, String, String) {
        let mut headers = vec!["Host: 127.0.0.1"];
        headers.extend(more);
        self.ask(&format!("GET {path}"), &headers, "")
    }
}

const TOKEN: &str = "Authorization: Bearer wgr_x";

#[test]
fn every_route_is_there_and_asks_for_a_login_unless_it_is_public() {
    let server = server();
    for (method, path) in ROUTES {
        let path = path.replace("{id}", "abcdefgh").replace("{name}", "x");
        let host = ["Host: 127.0.0.1", "Origin: http://127.0.0.1"];
        let (status, _, body) = server.ask(&format!("{method} {path}"), &host, "");
        let open = path.starts_with("/api/v1/links/") || path == "/api/v1/login";
        match path.as_str() {
            "/healthz" => assert_eq!(status, 204),
            _ if open => assert_eq!(status, 400, "{method} {path}: {body}"),
            _ => assert_eq!(status, 401, "{method} {path}: {body}"),
        }
    }
    let (status, _, body) = server.get("/api/v1/nothing", &[]);
    assert_eq!((status, body.as_str()), (404, r#"{"code":"not_found"}"#));
}

#[test]
fn a_foreign_name_or_origin_is_turned_away() {
    let server = server();
    let status = |head: &str, headers: &[&str]| server.ask(head, headers, "").0;
    let state = "GET /api/v1/state";
    for host in [
        "127.0.0.1",
        "[::1]:8080",
        "192.0.2.7",
        "localhost:1",
        "VPN.example.net",
    ] {
        assert_eq!(status(state, &[&format!("Host: {host}")]), 401, "{host}");
    }
    for host in ["evil.example", "127.0.0.1.evil.example", ""] {
        assert_eq!(status(state, &[&format!("Host: {host}")]), 421, "{host}");
    }
    let post = "POST /api/v1/logout";
    let host = "Host: vpn.example.net";
    // Behind the proxy the page is on HTTPS.
    assert_eq!(
        status(post, &[host, "Origin: https://vpn.example.net"]),
        401
    );
    for origin in ["https://evil.example", "http://vpn.example.net:81", "null"] {
        assert_eq!(
            status(post, &[host, &format!("Origin: {origin}")]),
            400,
            "{origin}"
        );
    }
    assert_eq!(status(post, &[host]), 400);
}

#[test]
fn a_path_that_is_no_text_is_nowhere() {
    let server = server();
    let headers = ["Host: 127.0.0.1", "Origin: http://127.0.0.1"];
    for path in ["/api/v1/admins/%ff%fe", "/%c3%28"] {
        let (status, _, body) = server.ask(&format!("DELETE {path}"), &headers, "");
        assert_eq!(
            (status, body.as_str()),
            (404, r#"{"code":"not_found"}"#),
            "{path}"
        );
    }
    // An escape that is none is left to the route.
    let odd = server.ask("DELETE /api/v1/admins/50%", &headers, "");
    assert_eq!(odd.0, 401, "{}", odd.2);
}

#[test]
fn a_forwarded_address_counts_only_from_the_proxy_and_only_its_last_entry() {
    for (proxied, sent, told) in [
        (
            true,
            "X-Forwarded-For: 198.51.100.1, 203.0.113.9",
            Some("203.0.113.9"),
        ),
        // A proxy may add a header line of its own rather than lengthen the sender's.
        (
            true,
            "X-Forwarded-For: 198.51.100.1\r\nX-Forwarded-For: 203.0.113.9",
            Some("203.0.113.9"),
        ),
        (true, "X-Other: 1", None),
        (false, "X-Forwarded-For: 203.0.113.9", Some("127.0.0.1")),
    ] {
        let server = server_with(Config {
            proxied,
            ..Config::default()
        });
        server.get("/api/v1/live", &[TOKEN, sent]);
        let via = server.asked.recv().unwrap().via.unwrap();
        assert_eq!(via.ip, told.map(|ip| ip.parse().unwrap()), "{sent}");
        assert_eq!(via.https, proxied);
    }
}

#[test]
fn equal_documents_are_not_sent_twice() {
    let server = server();
    let (status, head, body) = server.get("/api/v1/live", &[TOKEN]);
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    let tag = head.split("etag: ").nth(1).unwrap().lines().next().unwrap();
    let again = server.get("/api/v1/live", &[TOKEN, &format!("If-None-Match: {tag}")]);
    assert_eq!((again.0, again.2.as_str()), (304, ""));
    assert_eq!(
        server
            .get("/api/v1/live", &[TOKEN, "If-None-Match: \"0\""])
            .0,
        200
    );
}

#[test]
fn public_files_go_to_anyone_and_the_rest_to_a_page_cookie() {
    let server = server();
    for path in ["/login", "/welcome/", "/setup", "/_next/static/door.js"] {
        let (status, head, _) = server.get(path, &[]);
        assert_eq!(status, 200, "{path}");
        assert!(head.contains("content-encoding: gzip"), "{head}");
        assert!(head.contains("etag: "), "{head}");
    }
    let (_, head, body) = server.get("/_next/static/door.js", &[]);
    assert_eq!(body, "public");
    assert!(
        head.contains("cache-control: public, max-age=31536000, immutable"),
        "{head}"
    );
    assert!(server
        .get("/login", &[])
        .1
        .contains("cache-control: no-cache"));
    let tag = head.split("etag: ").nth(1).unwrap().lines().next().unwrap();
    let seen = format!("If-None-Match: {tag}");
    assert_eq!(server.get("/_next/static/door.js", &[&seen]).0, 304);

    for cookie in ["X-None: 1", "Cookie: page=bad", "Cookie: __Host-page=good"] {
        // Behind the proxy the cookie has the name it has over TLS.
        let good = cookie.contains("__Host-");
        let (status, head, body) = server.get("/", &[cookie]);
        if good {
            assert_eq!((status, body.as_str()), (200, "app"));
        } else {
            assert_eq!(status, 303, "{cookie}");
            assert!(head.contains("location: /login"), "{head}");
            assert_eq!(server.get("/_next/static/a.js", &[cookie]).0, 404);
        }
    }
    assert_eq!(
        server
            .get("/_next/static/a.js", &["Cookie: a=1; __Host-page=good"])
            .2,
        "private"
    );
    // The page cookie opens no route of the API.
    assert_eq!(
        server.get("/api/v1/state", &["Cookie: __Host-page=good"]).0,
        401
    );
    assert_eq!(server.get("/nothing", &[]).0, 404);
}

/// The page that `ui` built, if it is in this program: its files have the names that we look for.
#[test]
fn the_built_page_has_all_that_a_browser_asks_for_before_a_login() {
    let site = Site::embedded();
    if site.is_placeholder() {
        eprintln!("skipped: ui/out was not there when this was built");
        return;
    }
    for path in ["/login", "/welcome/", "/setup/"] {
        let name = site.find(path).map(|file| file.0);
        assert!(name.is_some_and(|n| site.is_public(n)), "{path}: {name:?}");
    }
    assert!(site.find("/").is_some_and(|file| !site.is_public(file.0)));
}

#[test]
fn with_the_keeper_away_the_api_says_so_and_a_public_file_still_loads() {
    let server = server();
    server.keeper.shutdown(std::net::Shutdown::Both).unwrap();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(server.get("/healthz", &[]).0, 503);
    let (status, _, body) = server.get("/api/v1/live", &[TOKEN]);
    assert_eq!((status, body.as_str()), (503, r#"{"code":"keeper_away"}"#));
    assert_eq!(server.get("/_next/static/door.js", &[]).2, "public");
}

#[test]
fn answers_carry_the_policy_and_no_name_of_the_product() {
    let server = server();
    for path in ["/nothing", "/healthz", "/", "/login", "/api/v1/state"] {
        let (_, head, body) = server.get(path, &[]);
        assert!(
            head.contains("content-security-policy: default-src 'none'"),
            "{head}"
        );
        assert!(head.contains("x-content-type-options: nosniff"));
        assert!(head.contains("referrer-policy: no-referrer"));
        assert!(
            !head.contains("wgrest") && !body.contains("wgrest"),
            "{head}{body}"
        );
    }
}

/// Reads until `what` has come, or the end.
fn until(stream: &mut TcpStream, seen: &mut String, what: &str) -> bool {
    let mut buffer = [0; 4096];
    // A stream that beats never runs into its read timeout.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !seen.contains(what) {
        if Instant::now() > deadline {
            return false;
        }
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return false,
            Ok(got) => seen.push_str(&String::from_utf8_lossy(&buffer[..got])),
        }
    }
    true
}

impl Server {
    fn events(&self) -> (TcpStream, String) {
        let headers = ["Host: 127.0.0.1", TOKEN];
        let mut stream = self.send("GET /api/v1/events", &headers, "", "keep-alive");
        stream
            .set_read_timeout(Some(Duration::from_secs(25)))
            .unwrap();
        let mut seen = String::new();
        assert!(until(&mut stream, &mut seen, "\r\n\r\n"), "{seen}");
        (stream, seen)
    }

    /// The id of the next watch that reached the keeper.
    fn watched(&self) -> u64 {
        loop {
            let message = self.asked.recv_timeout(Duration::from_secs(5)).unwrap();
            if matches!(message.act, Do::Watch(_)) {
                return message.id;
            }
        }
    }
}

#[test]
fn a_stream_starts_whole_waits_two_seconds_between_documents_and_beats() {
    let server = server();
    let (mut stream, mut seen) = server.events();
    assert!(
        seen.to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "{seen}"
    );
    assert!(
        until(&mut stream, &mut seen, "data: {\"revision\""),
        "{seen}"
    );
    let id = server.watched();
    let started = Instant::now();
    let push = line(id, Answer::Doc(Document::Live(Box::default())));
    (&server.keeper).write_all(push.as_bytes()).unwrap();
    seen.clear();
    assert!(until(&mut stream, &mut seen, "data: "), "{seen}");
    assert!(
        started.elapsed() > Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    seen.clear();
    assert!(until(&mut stream, &mut seen, ":\n\n"), "no comment: {seen}");
    drop(stream);
}

#[test]
fn the_seventeenth_stream_is_refused_and_a_closed_one_frees_its_place() {
    let server = server();
    let mut streams: Vec<_> = (0..16).map(|_| server.events()).collect();
    let (status, _, body) = server.get("/api/v1/events", &[TOKEN]);
    assert_eq!(status, 429, "{body}");
    assert!(body.contains("slow_down"), "{body}");
    let (stream, _) = streams.pop().unwrap();
    drop(stream);
    // hyper sees the closed connection at once or with its next line.
    let deadline = Instant::now() + Duration::from_secs(25);
    while server.app.streams.available_permits() == 0 {
        assert!(Instant::now() < deadline, "the place stayed taken");
        thread::sleep(Duration::from_millis(100));
    }
    // And the keeper is told to stop.
    let stopped = server
        .asked
        .try_iter()
        .any(|m| matches!(m.act, Do::Unwatch(_)));
    assert!(stopped || server.asked.recv_timeout(Duration::from_secs(5)).is_ok());
}

#[test]
fn streams_that_the_keeper_has_not_let_in_take_no_place() {
    let server = server();
    let strange = ["Host: 127.0.0.1", "Authorization: Bearer wgr_unanswered"];
    let _held: Vec<_> = (0..16)
        .map(|_| server.send("GET /api/v1/events", &strange, "", "keep-alive"))
        .collect();
    thread::sleep(Duration::from_millis(500));
    let (_, seen) = server.events();
    assert!(seen.starts_with("HTTP/1.1 200"), "{seen}");
}

#[test]
fn a_stream_ends_with_the_login() {
    let headers = [
        "Host: 127.0.0.1",
        "Origin: http://127.0.0.1",
        "Content-Type: application/json",
        TOKEN,
    ];
    for (head, body, status) in [
        ("POST /api/v1/logout", "", 204),
        ("PUT /api/v1/password", r#"{"current":"a","new":"b"}"#, 204),
        // A setup link sets a new password too.
        (
            "POST /api/v1/links/welcome",
            r#"{"code":"a","name":"rosa","password":"b"}"#,
            200,
        ),
    ] {
        let server = server();
        let (mut stream, mut seen) = server.events();
        assert!(until(&mut stream, &mut seen, "data: "), "{seen}");
        assert_eq!(server.ask(head, &headers, body).0, status, "{head}");
        let started = Instant::now();
        seen.clear();
        // The last chunk of a body that is over.
        assert!(until(&mut stream, &mut seen, "0\r\n\r\n"), "{seen}");
        assert!(started.elapsed() < Duration::from_secs(5), "{head}");
    }
}

#[test]
fn a_change_that_waits_for_its_confirm_closes_every_connection() {
    let server = server();
    let (mut events, mut seen) = server.events();
    let mut idle = server.send("GET /healthz", &["Host: 127.0.0.1"], "", "keep-alive");
    assert!(until(&mut idle, &mut String::new(), "\r\n\r\n"));
    let mut silent = TcpStream::connect(server.at).unwrap();
    let headers = ["Host: 127.0.0.1", "Origin: http://127.0.0.1", TOKEN];
    let stop = "POST /api/v1/networks/wg0/stop";
    let mut asking = server.send(stop, &headers, "", "keep-alive");
    let mut answer = String::new();
    asking
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    asking.read_to_string(&mut answer).unwrap();
    let (status, head, body) = parsed(&answer);
    assert_eq!(status, 200);
    assert!(body.contains(r#""confirm":{"id":1"#), "{body}");
    // So that a browser does not send the confirm on this one.
    assert!(head.contains("connection: close"), "{head}");
    assert!(closed_within(&mut idle, 3), "an idle connection stayed");
    assert!(closed_within(&mut silent, 3), "a silent connection stayed");
    assert!(until(&mut events, &mut seen, "0\r\n\r\n"), "{seen}");
    assert!(closed_within(&mut events, 3), "a stream stayed");
    assert_eq!(server.get("/healthz", &[]).0, 204);
}

#[test]
fn a_socket_that_is_taken_away_takes_its_connections_along() {
    let (web, _keeper) = UnixStream::pair().unwrap();
    let (link, _) = KeeperLink::start(web, receive, || {}).unwrap();
    let app = Arc::new(App::new(link, Config::default(), Site::new(PAGE, PUBLIC)));
    let (say, listens) = tokio::sync::mpsc::unbounded_channel();
    thread::spawn(move || {
        runtime()
            .unwrap()
            .block_on(serve_on(Vec::new(), listens, app))
    });
    let (gone, stays) = ["127.0.0.1:0"; 2]
        .map(|at| TcpListener::bind(at).unwrap())
        .into();
    let listen = |sockets: &[&TcpListener]| {
        let handles = sockets.iter().map(|s| s.try_clone().unwrap().into());
        let listen = Listen {
            sockets: sockets.iter().map(|s| s.local_addr().unwrap()).collect(),
            names: Vec::new(),
            certificate: Certificate::Off("vpn.example.net".parse().unwrap()),
            inside: Vec::new(),
            security_notice: false,
        };
        say.send((listen, handles.collect())).unwrap();
    };
    let connect = |to: &TcpListener| {
        let mut stream = TcpStream::connect(to.local_addr().unwrap()).unwrap();
        let get = b"GET /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        stream.write_all(get).unwrap();
        assert!(until(&mut stream, &mut String::new(), "login"));
        stream
    };
    listen(&[&gone]);
    let mut open = connect(&gone);
    // One more socket is no reason to close anything.
    listen(&[&gone, &stays]);
    let _new = connect(&stays);
    assert!(!closed_within(&mut open, 1), "closed for nothing");
    listen(&[&stays]);
    assert!(closed_within(&mut open, 3), "still served");
    connect(&stays);
}

#[test]
fn an_error_of_the_keeper_ends_a_stream() {
    let server = server();
    let (mut stream, mut seen) = server.events();
    assert!(until(&mut stream, &mut seen, "data: "), "{seen}");
    let id = server.watched();
    let ended = line(id, Answer::Error(Code::LoginNeeded.into()));
    (&server.keeper).write_all(ended.as_bytes()).unwrap();
    seen.clear();
    assert!(until(&mut stream, &mut seen, "0\r\n\r\n"), "{seen}");
}

/// Whether the server closes this connection within `seconds`.
fn closed_within(stream: &mut TcpStream, seconds: u64) -> bool {
    stream
        .set_read_timeout(Some(Duration::from_secs(seconds)))
        .unwrap();
    let mut rest = Vec::new();
    match stream.read_to_end(&mut rest) {
        Ok(_) => true,
        Err(e) => e.kind() == io::ErrorKind::ConnectionReset,
    }
}

#[test]
fn the_33rd_connection_of_an_address_is_closed_and_a_slow_sender_is_dropped() {
    let server = server_with(Config::default());
    let started = Instant::now();
    let mut slow: Vec<TcpStream> = (0..32)
        .map(|_| {
            let mut stream = TcpStream::connect(server.at).unwrap();
            stream.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
            stream
        })
        .collect();
    let mut one_more = TcpStream::connect(server.at).unwrap();
    assert!(closed_within(&mut one_more, 3), "a 33rd connection stayed");
    assert!(closed_within(&mut slow[0], 15), "a slow sender stayed");
    let took = started.elapsed();
    assert!(
        took > Duration::from_secs(8) && took < Duration::from_secs(14),
        "{took:?}"
    );
}

#[test]
fn a_slow_body_is_dropped_too() {
    let server = server();
    let mut stream = TcpStream::connect(server.at).unwrap();
    let head = "POST /api/v1/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\n\
                Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{";
    stream.write_all(head.as_bytes()).unwrap();
    let started = Instant::now();
    let mut dripping = stream.try_clone().unwrap();
    thread::spawn(move || {
        while dripping.write_all(b" ").is_ok() {
            thread::sleep(Duration::from_secs(1));
        }
    });
    assert!(closed_within(&mut stream, 15), "a slow body stayed");
    assert!(started.elapsed() < Duration::from_secs(14));
}

#[test]
fn a_huge_head_is_refused() {
    let server = server();
    let large = format!("X-Large: {}", "a".repeat(40_000));
    assert_eq!(server.get("/healthz", &[&large]).0, 431);
}

#[test]
fn who_reads_nothing_loses_the_connection_after_thirty_seconds() {
    let server = server();
    let mut stream = TcpStream::connect(server.at).unwrap();
    let one = format!("GET /api/v1/check/report HTTP/1.1\r\nHost: 127.0.0.1\r\n{TOKEN}\r\n\r\n");
    // More than the buffers of both ends hold.
    stream.write_all(one.repeat(8).as_bytes()).unwrap();
    let held = || lock_taken(&server.app);
    thread::sleep(Duration::from_secs(20));
    assert_eq!(held(), 1, "gone too early");
    thread::sleep(Duration::from_secs(20));
    assert_eq!(held(), 0, "a reader that reads nothing stayed");
    drop(stream);
}

fn lock_taken(app: &App) -> usize {
    app.places.0.lock().unwrap().all
}

#[test]
fn the_name_of_a_certificate_or_a_proxy_is_answered() {
    for certificate in [
        Certificate::LetsEncrypt("vpn.example.net".parse().unwrap()),
        Certificate::Off("vpn.example.net".parse().unwrap()),
    ] {
        let config = Config::from(&Listen {
            sockets: Vec::new(),
            names: Vec::new(),
            certificate,
            inside: Vec::new(),
            security_notice: false,
        });
        assert!(answers_to("vpn.example.net", &config.names), "{config:?}");
    }
}

#[test]
fn what_is_served_is_what_the_api_describes() {
    let text = include_str!("../../../../api/openapi.json");
    let api: serde_json::Value = serde_json::from_str(text).unwrap();
    let mut described: Vec<(String, String)> = api["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, of)| {
            let methods = of.as_object().unwrap().keys();
            methods.map(move |m| (m.to_ascii_uppercase(), path.clone()))
        })
        .collect();
    let mut served: Vec<(String, String)> = ROUTES
        .iter()
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    described.sort();
    served.sort();
    assert_eq!(served, described);
}

#[cfg(feature = "tls")]
mod tls {
    //! HTTPS with the own certificate.

    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{
        ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
    };

    use super::*;

    /// Takes any certificate: the test compares its fingerprint itself, as a person would.
    #[derive(Debug)]
    struct Any;

    impl ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            crate::tls::provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// One request over TLS; also the fingerprint of the certificate that came.
    fn ask(at: SocketAddr, request: &str) -> (String, (u16, String, String)) {
        let provider = crate::tls::provider();
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Any))
            .with_no_client_auth();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let connection = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut stream = StreamOwned::new(connection, TcpStream::connect(at).unwrap());
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        let leaf = stream.conn.peer_certificates().unwrap()[0].clone();
        (crate::tls::fingerprint(&leaf), parsed(&answer))
    }

    #[test]
    fn the_served_certificate_is_the_one_that_is_told_and_its_origin_is_https() {
        let server = server_with(Config {
            tls: true,
            ..Config::default()
        });
        let folder = std::env::temp_dir().join(format!("web-tls-{}", std::process::id()));
        let served = crate::tls::own(&folder, &["192.0.2.7".parse().unwrap()]).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        server.app.certs.serve(Some(served.clone()));
        let get = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let (fingerprint, (status, head, _)) = ask(server.at, get);
        assert_eq!((fingerprint, status), (served.state.fingerprint, 204));
        assert!(!head.contains("wgrest"), "{head}");
        let post = |origin: &str| {
            let request = format!(
                "POST /api/v1/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {origin}\r\n\
                 Connection: close\r\nContent-Length: 0\r\n\r\n"
            );
            ask(server.at, &request).1 .0
        };
        assert_eq!(post("https://127.0.0.1"), 401);
        assert_eq!(post("http://127.0.0.1"), 400);
    }
}
mod confirm;

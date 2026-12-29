//! The verbs against `fake-keeper`, and every code against a socket that only refuses.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use wgrest_core::code::{Code, Values};
use wgrest_core::wire::{Answer, Message, Reply};

use super::{dispatch, init, words};

/// A folder of this call's own: the tests run side by side.
fn folder(name: &str) -> PathBuf {
    static CALLS: AtomicU32 = AtomicU32::new(0);
    let own = (std::process::id(), CALLS.fetch_add(1, Ordering::Relaxed));
    let path = std::env::temp_dir().join(format!("wgrest-cli-{name}-{}-{}", own.0, own.1));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

struct Fake {
    child: Child,
    socket: PathBuf,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(self.socket.parent().unwrap());
    }
}

/// `fake-keeper` with a socket of its own; `state` changes its `state.json`.
fn fake(name: &str, flags: &[&str], state: fn(&mut serde_json::Value)) -> Fake {
    // `cargo test -p wgrest -p wgrest-doubles` puts it above the folder of this test.
    let exe = std::env::current_exe().unwrap();
    let keeper = exe
        .ancestors()
        .map(|folder| folder.join("fake-keeper"))
        .find(|path| path.is_file())
        .expect("fake-keeper: build it with `cargo test -p wgrest -p wgrest-doubles`");
    let dir = folder(name);
    let (socket, file) = (dir.join("keeper.sock"), dir.join("state.json"));
    let mut json =
        serde_json::from_str(include_str!("../../../../tests/doubles/state.json")).unwrap();
    state(&mut json);
    std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();
    let child = Command::new(keeper)
        .arg("--state")
        .arg(file)
        .arg("--socket")
        .arg(&socket)
        .args(flags)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while UnixStream::connect(&socket).is_err() {
        assert!(started.elapsed() < Duration::from_secs(20), "no socket");
        thread::sleep(Duration::from_millis(20));
    }
    Fake { child, socket }
}

fn typed(socket: &std::path::Path, line: &str, input: &str) -> (ExitCode, String) {
    let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    let mut out = Vec::new();
    let code = dispatch(&args, socket, &mut input.as_bytes(), &mut out);
    (code, String::from_utf8(out).unwrap())
}

fn said(fake: &Fake, line: &str) -> String {
    let (code, out) = typed(&fake.socket, line, "");
    assert_eq!(code, ExitCode::SUCCESS, "{line}: {out}");
    out
}

fn refused(fake: &Fake, line: &str) -> String {
    let (code, out) = typed(&fake.socket, line, "");
    assert_eq!(code, ExitCode::FAILURE, "{line}: {out}");
    out
}

#[test]
fn a_device_goes_in_is_paused_and_goes_out() {
    let fake = fake("device", &[], |_| {});
    assert!(said(&fake, "device").contains("Rosa phone"));
    let added = said(&fake, "device add tablet --person Rosa");
    assert!(added.contains("PrivateKey = "), "{added}");
    assert!(!added.contains("<private key>"), "{added}");
    assert!(added.contains('█'), "no code to scan: {added}");
    assert!(said(&fake, "device pause tablet").contains("Done"));
    assert!(said(&fake, "device show tablet").contains("Paused"));
    said(&fake, "device resume tablet");
    let link = said(&fake, "device add guest --link");
    assert!(link.contains("https://vpn.example.net/setup#"), "{link}");
    said(&fake, "device remove tablet");
    assert!(!said(&fake, "device").contains("tablet"));
    assert!(refused(&fake, "device show tablet").contains("nothing of that name"));
}

#[test]
fn a_device_is_added_on_an_exit_by_its_name() {
    let fake = fake("on-exit", &[], |_| {});
    let file = fake.socket.with_file_name("home.conf");
    let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    std::fs::write(
        &file,
        format!("[Interface]\nPrivateKey = {key}\nAddress = 10.99.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = 203.0.113.99:51820\nAllowedIPs = 0.0.0.0/0\n"),
    )
    .unwrap();
    said(&fake, &format!("exit add home {}", file.display()));
    said(&fake, "device add tablet --exit home");
    let not_one = refused(&fake, "device add radio --exit nowhere");
    assert!(not_one.contains("nothing of that name"), "{not_one}");
}

#[test]
fn every_verb_that_the_double_answers() {
    let fake = fake(
        "verbs",
        &["--engine", "--linked", "--apps_possible", "--changed"],
        |_| {},
    );
    assert!(said(&fake, "network").contains("wg0"));
    assert!(said(&fake, "network file wg0").contains("(hidden)"));
    assert!(said(&fake, "apply").contains("wg1"));
    said(&fake, "apply wg0");
    assert!(said(&fake, "network adopt wg1").contains("never run"));
    said(&fake, "down wg0");
    said(&fake, "network start wg0");
    assert!(said(&fake, "exit").contains("ForestVPN apps: off"));
    said(&fake, "exit apps on");
    assert!(said(&fake, "exit apps").contains("on, "));
    said(&fake, "exit apps off");
    assert!(said(&fake, "exit pair").contains("FAKE-CODE"));
    assert!(said(&fake, "check").contains("clock: fine"));
    assert!(said(&fake, "check --bundle").contains("engine: fine"));
    let link = said(&fake, "setup-link");
    assert!(link.contains("https://vpn.example.net/welcome#"), "{link}");
    // Nothing waits, so there is nothing to keep.
    assert!(refused(&fake, "confirm").contains("Too late"));
}

#[test]
fn a_backup_goes_to_a_new_file_of_its_own_and_comes_back() {
    let fake = fake("backup", &[], |_| {});
    let path = fake.socket.with_file_name("backup");
    let line = format!("backup --out {}", path.display());
    let (code, out) = typed(&fake.socket, &line, "a passphrase of mine\n");
    assert_eq!(code, ExitCode::SUCCESS, "{out}");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Never over a file that is there.
    let (code, _) = typed(&fake.socket, &line, "a passphrase of mine\n");
    assert_eq!(code, ExitCode::FAILURE);
    let line = format!("restore {} --yes", path.display());
    let (code, out) = typed(&fake.socket, &line, "a passphrase of mine\n");
    assert_eq!(code, ExitCode::SUCCESS, "{out}");
    assert!(out.contains("Restored"), "{out}");
    let (_, out) = typed(&fake.socket, "backup", "short\n");
    assert!(out.contains("at least 12"), "{out}");
}

#[test]
fn a_change_that_waits_says_how_to_keep_it() {
    let fake = fake("confirm", &[], |_| {});
    let out = said(&fake, "network set wg0 --port 51999");
    assert!(out.contains("wgrest confirm"), "{out}");
    said(&fake, "confirm");
}

#[test]
fn init_adds_what_is_missing_and_a_second_run_changes_nothing() {
    let fake = fake("init", &[], |json| {
        json["state"]["server"]["address"] = serde_json::Value::Null;
    });
    let settings = init::parse("[Server]\n# Address = vpn.example.org\n").unwrap();
    let here = empty_server();
    let run = || initialised(&fake, &settings, &here);
    assert!(run().contains("address is set"));
    assert_eq!(run(), "");
    assert!(said(&fake, "setup-link").contains("vpn.example.org"));
}

// The link of a rented server can be opened as it is printed, and the shell can add a device.
#[test]
fn init_takes_the_public_address_of_the_server_itself() {
    let fake = fake("own-address", &[], |json| {
        json["state"]["server"]["address"] = serde_json::Value::Null;
    });
    let run = || initialised(&fake, &init::Settings::default(), &empty_server());
    let first = run();
    assert!(first.contains("203.0.113.2"), "{first}");
    assert_eq!(run(), "");
    assert!(said(&fake, "setup-link").contains("https://203.0.113.2/welcome#"));
}

// Without an address `device add` refuses, so the step before it is named first.
#[test]
fn a_setup_link_offers_only_what_works() {
    let link = |name, state| said(&fake(name, &[], state), "setup-link");
    // With devices there already, a name for one more could be taken.
    let used = link("offer-used", |json| {
        json["state"]["devices"][0]["name"] = "phone".into();
    });
    assert!(!used.contains("without a browser"), "{used}");
    let adopted = link("offer-used-no-address", |json| {
        json["state"]["server"]["address"] = serde_json::Value::Null;
    });
    assert!(adopted.ends_with("wgrest init\n"), "{adopted}");
    let host = link("offer-host", no_devices);
    assert!(
        host.ends_with("Or without a browser: wgrest device add phone\n"),
        "{host}"
    );
    let unknown = link("offer-unknown", |json| {
        no_devices(json);
        json["state"]["server"]["address"] = serde_json::Value::Null;
    });
    assert!(
        unknown.ends_with(
            "first line:\nWGREST_ADDRESS=vpn.example.net wgrest init\nwgrest device add phone\n"
        ),
        "{unknown}"
    );
    let contained = link("offer-container", |json| {
        no_devices(json);
        json["state"]["server"]["address"] = serde_json::Value::Null;
        json["state"]["server"]["container"] = true.into();
    });
    assert!(
        contained.ends_with(
            "first line:\n\
             docker compose exec -e WGREST_ADDRESS=vpn.example.net wgrest wgrest init\n\
             docker compose exec wgrest wgrest device add phone\n"
        ),
        "{contained}"
    );
    // Without a network `device add` refuses as well; `init` makes one or says how to go on.
    let bare = link("offer-no-network", no_networks_but_an_admin);
    assert!(
        bare.ends_with("Or without a browser:\nwgrest init\nwgrest device add phone\n"),
        "{bare}"
    );
}

fn no_devices(json: &mut serde_json::Value) {
    json["state"]["devices"] = serde_json::json!([]);
}

fn no_networks_but_an_admin(json: &mut serde_json::Value) {
    json["state"]["networks"] = serde_json::json!([]);
    json["state"]["devices"] = serde_json::json!([]);
}

#[test]
fn a_refusal_for_no_address_names_the_command_of_a_container() {
    let fake = fake("refused-container", &[], |json| {
        json["state"]["server"]["address"] = serde_json::Value::Null;
        json["state"]["server"]["container"] = true.into();
    });
    let out = refused(&fake, "device add tablet");
    assert!(
        out.ends_with("docker compose exec -e WGREST_ADDRESS=vpn.example.net wgrest wgrest init\n"),
        "{out}"
    );
}

// A container's host has no `wgrest`: what is offered there is typed as `docker compose exec`.
#[test]
fn a_container_is_offered_only_commands_of_its_host() {
    let fake = fake("host-commands", &[], |json| {
        no_networks(json);
        json["state"]["server"]["address"] = "192.0.2.10".into();
        json["state"]["server"]["container"] = true.into();
    });
    let mut damaged = empty_server();
    damaged.damaged = vec!["wg0".to_owned()];
    let mut said_all = vec![
        refused(&fake, "device add phone --link"),
        said(&fake, "device"),
        initialised(&fake, &Default::default(), &damaged),
        initialised(&fake, &Default::default(), &taken_over_here()),
    ];
    let mut unreadable = empty_server();
    unreadable.others = vec!["wg0".to_owned()];
    said_all.push(initialised(&fake, &Default::default(), &unreadable));
    for out in said_all {
        let host = out.replace("docker compose exec wgrest wgrest ", "");
        assert_ne!(host, out, "no command in: {out}");
        for verb in ["apply", "confirm", "device", "init", "network"] {
            assert!(!host.contains(&format!("wgrest {verb}")), "{out}");
        }
    }
}

#[test]
fn where_no_address_is_known_the_shell_says_how_to_give_one() {
    let text = words::sentence(Code::AddressNeeded, &Default::default());
    assert!(text.contains("WGREST_ADDRESS="), "{text}");
}

#[test]
fn the_settings_of_init_come_from_the_file_and_the_environment_but_a_password_only_from_the_file() {
    let text = "# a note\n[Interface]\nListenPort = 51000\nAddress = 10.9.0.0/24\n\
                [Admin]\nName = rosa\nPassword = correct horse battery\n";
    let read = init::parse(text).unwrap();
    assert_eq!(read.port.as_deref(), Some("51000"));
    assert_eq!(read.range.as_deref(), Some("10.9.0.0/24"));
    assert_eq!(read.admin.as_deref(), Some("rosa"));
    assert_eq!(
        read.password.as_ref().map(|p| p.expose()),
        Some("correct horse battery")
    );
    assert_eq!(init::parse("[Server]\nAdress = x\n"), Err(2));
    assert_eq!(init::parse("[Peer]\n"), Err(1));

    let none = folder("setup").join("setup.conf");
    let env = |name: &str| (name == "WGREST_PORT").then(|| "7".to_owned());
    assert_eq!(
        init::read(&none, &env, false).unwrap().port.as_deref(),
        Some("7")
    );
    let env = |name: &str| (name == "WGREST_PASSWORD").then(|| "x".to_owned());
    assert!(init::read(&none, &env, false).is_err());
    let given = init::read(&none, &env, true).unwrap().given;
    assert_eq!(given.as_ref().map(|p| p.expose()), Some("x"));

    let text = "[Server]\n# Proxy = dash.example.net 172.20.0.5\n";
    let file = init::parse(text).unwrap().proxy;
    assert_eq!(file.as_deref(), Some("dash.example.net 172.20.0.5"));
    let env = |name: &str| (name == "WGREST_PROXY").then(|| "d.example.net ::1".to_owned());
    assert_eq!(
        init::read(&none, &env, false).unwrap().proxy.as_deref(),
        Some("d.example.net ::1")
    );
}

#[test]
fn init_sets_a_proxy_only_where_the_certificate_is_the_servers_own() {
    let settings = init::parse("[Server]\nProxy = dash.example.net 172.20.0.5\n").unwrap();
    let here = empty_server();
    let own = fake("proxy", &[], |_| {});
    let run = || initialised(&own, &settings, &here);
    assert!(run().contains("proxy is set"));
    assert_eq!(run(), "");
    let link = said(&own, "setup-link");
    assert!(link.contains("https://dash.example.net/welcome#"), "{link}");
    // The browser sees the proxy's certificate, not this server's.
    assert!(!link.contains("ingerprint"), "{link}");

    // A link that names the proxy says nothing of this server's private address.
    let private = fake("proxy-private", &[], |json| {
        json["state"]["server"]["address"] = serde_json::json!("192.168.1.5");
        json["state"]["server"]["certificate"] = serde_json::json!(
            {"proxy": {"name": "dash.example.net", "from": "172.20.0.5/32"}}
        );
    });
    let link = said(&private, "setup-link");
    assert!(!link.contains("private"), "{link}");

    let trusted = fake("proxy-kept", &[], |json| {
        json["state"]["server"]["certificate"] =
            serde_json::json!({"lets_encrypt": "vpn.example.net"});
    });
    assert_eq!(initialised(&trusted, &settings, &here), "");
}

/// Answers every ask with this code.
fn refuser(code: Code) -> PathBuf {
    let socket = folder(code.as_str()).join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut out = stream.try_clone().unwrap();
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let message: Message = serde_json::from_str(&line).unwrap();
                let reply = Reply {
                    id: message.id,
                    reply: Answer::Error(code.into()),
                };
                let mut bytes = serde_json::to_vec(&reply).unwrap();
                bytes.push(b'\n');
                if out.write_all(&bytes).is_err() {
                    break;
                }
            }
        }
    });
    socket
}

#[test]
fn every_verb_prints_the_sentence_of_every_code() {
    let file = folder("any").join("file");
    std::fs::write(&file, "x").unwrap();
    let file = file.display();
    let verbs = [
        "device".to_owned(),
        "device add phone".to_owned(),
        "device pause phone".to_owned(),
        "exit".to_owned(),
        format!("exit add home {file}"),
        "exit apps on".to_owned(),
        "network".to_owned(),
        "network add".to_owned(),
        "down wg0".to_owned(),
        "apply wg0".to_owned(),
        "confirm".to_owned(),
        "check".to_owned(),
        "backup --plain".to_owned(),
        format!("restore {file}"),
        "setup-link".to_owned(),
    ];
    for code in Code::ALL {
        let sentence = words::sentence(*code, &Values::new());
        assert!(!sentence.contains(['{', '}']), "{code}: {sentence}");
        assert!(
            !sentence.ends_with(&format!("({code})")),
            "{code} has no words"
        );
        let socket = refuser(*code);
        for verb in &verbs {
            let (exit, out) = typed(&socket, verb, "\n");
            assert_eq!(exit, ExitCode::FAILURE, "{verb} {code}");
            assert_eq!(out.lines().last(), Some(sentence.as_str()), "{verb}");
        }
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }
}

#[test]
fn a_keeper_that_is_not_there_and_words_that_are_wrong() {
    let socket = folder("none").join("s");
    let (code, out) = typed(&socket, "device", "");
    assert_eq!(code, ExitCode::FAILURE);
    assert!(out.contains("does not answer"), "{out}");
    for line in ["", "frobnicate", "device add", "device --no-such", "down"] {
        let (code, out) = typed(&socket, line, "");
        assert_eq!(code, ExitCode::from(2), "{line}: {out}");
    }
    // Words that are wrong stop these two before they look at the machine.
    for line in ["upgrade --from", "upgrade now", "uninstall --force"] {
        let (code, out) = typed(&socket, line, "");
        assert_eq!(code, ExitCode::from(2), "{line}: {out}");
    }
    let (code, out) = typed(&socket, "about-data", "");
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains("Never stored or logged"), "{out}");
}

#[test]
fn times_and_dates_read_and_print() {
    assert_eq!(words::time(1_798_102_800), "2026-12-24 09:00 UTC");
    assert_eq!(words::date("2026-12-24"), Some(1_798_070_400));
    assert_eq!(words::date("2028-02-29"), Some(1_835_395_200));
    for wrong in ["2026-02-30", "2026-13-01", "26-1-1", "tomorrow"] {
        assert_eq!(words::date(wrong), None, "{wrong}");
    }
}

fn empty_server() -> init::Here {
    init::Here {
        setup: folder("here").join("setup.conf"),
        taken: Default::default(),
        others: Vec::new(),
        takeable: Vec::new(),
        damaged: Vec::new(),
        firewalls: || (Vec::new(), false),
    }
}

/// What `init` says on a machine like `here`.
fn initialised(fake: &Fake, settings: &init::Settings, here: &init::Here) -> String {
    let (mut reader, mut out) = (std::io::empty(), Vec::new());
    let mut shell = super::Shell::new(&fake.socket, &mut reader, &mut out);
    init::run(&mut shell, settings, here).unwrap();
    String::from_utf8(out).unwrap()
}

fn no_networks(json: &mut serde_json::Value) {
    json["state"]["networks"] = serde_json::json!([]);
    json["state"]["devices"] = serde_json::json!([]);
    json["state"]["admins"] = serde_json::json!([]);
}

#[test]
fn init_beside_a_wireguard_that_runs_takes_the_next_port_and_says_so() {
    let fake = fake("beside", &[], no_networks);
    let mut here = empty_server();
    here.taken = [51820, 51821].into();
    here.others = vec!["wg0".to_owned()];
    let out = initialised(&fake, &Default::default(), &here);
    assert!(out.contains("UDP 51822"), "{out}");
    assert!(out.contains("cannot take it over as it is"), "{out}");
    assert!(out.contains("TCP 443"), "{out}");
    assert!(said(&fake, "network").contains("51822"));
}

/// A server with one WireGuard file that can be taken over.
fn taken_over_here() -> init::Here {
    let mut here = empty_server();
    here.taken = [51820].into();
    here.others = vec!["wg0".to_owned()];
    here.takeable = here.others.clone();
    here
}

#[test]
fn init_makes_no_second_network_beside_a_file_that_can_be_taken_over() {
    let fake = fake("takeable", &[], no_networks);
    let out = initialised(&fake, &Default::default(), &taken_over_here());
    assert_eq!(state_of(&fake)["networks"], serde_json::json!([]), "{out}");
    for words in [
        "WireGuard is here already (wg0).",
        "no second network",
        "wgrest network adopt <name>",
        "wgrest network add",
        "open TCP 443.",
    ] {
        assert!(out.contains(words), "{words}: {out}");
    }
    assert!(!out.contains("UDP"), "{out}");
}

#[test]
fn init_makes_its_own_network_beside_one_when_a_port_or_a_range_is_set() {
    for (name, settings) in [
        ("port-set", "[Interface]\nListenPort = 51900\n"),
        ("range-set", "[Interface]\nAddress = 10.9.0.1/24\n"),
    ] {
        let fake = fake(name, &[], no_networks);
        let settings = init::parse(settings).unwrap();
        let out = initialised(&fake, &settings, &taken_over_here());
        assert!(out.contains("The first network is made"), "{out}");
        assert!(out.contains("the page can take it over"), "{out}");
    }
}

#[test]
fn only_a_server_file_that_reads_without_a_fault_can_be_taken_over() {
    let key = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let server =
        format!("[Interface]\nPrivateKey = {key}\nAddress = 10.7.0.1/24\nListenPort = 51820\n");
    let can = |text: &str| init::offered("wg0", text).map(|n| n.is_some());
    assert_eq!(can(&server), Some(true));
    assert_eq!(can(&format!("{server}SaveConfig = true\n")), Some(false));
    assert_eq!(
        can(&server.replace("ListenPort = 51820\n", "")),
        Some(false)
    );
    let client = format!("[Interface]\nPrivateKey = {key}\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n");
    assert_eq!(can(&client), None);
}

#[test]
fn what_the_page_cannot_take_over_is_not_called_takeable() {
    let dir = folder("wireguard");
    let key = "aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let server =
        format!("[Interface]\nPrivateKey = {key}\nAddress = 10.7.0.1/24\nListenPort = 51820\n");
    std::fs::write(dir.join("elsewhere"), &server).unwrap();
    std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("wg0.conf")).unwrap();
    let mut here = empty_server();
    here.look(&dir);
    assert_eq!((here.takeable.len(), here.others.len()), (0, 1));
    // A comment in an old encoding is no fault: the page takes this one.
    let old = [b"# caf\xe9\n".as_slice(), server.as_bytes()].concat();
    std::fs::write(dir.join("wg1.conf"), old).unwrap();
    // One of wgrest's own that came with a backup of the folder, and one of those with a fault.
    let own = |line: &str| server.replace("ListenPort = 51820", line);
    std::fs::write(
        dir.join("wg2.conf"),
        own("ListenPort = 1\n# Adopted = none"),
    )
    .unwrap();
    std::fs::write(
        dir.join("wg3.conf"),
        own("ListenPort = x\n# Adopted = none"),
    )
    .unwrap();
    let mut here = empty_server();
    here.look(&dir);
    assert_eq!(here.takeable, ["wg1", "wg2"]);
    assert_eq!(here.damaged, ["wg3"]);
    assert!(here.taken.contains(&51820));
}

#[test]
fn init_makes_no_new_network_in_place_of_one_whose_file_has_a_fault() {
    let fake = fake("damaged", &[], no_networks);
    let mut here = empty_server();
    here.damaged = vec!["wg0".to_owned()];
    let settings = init::parse("[Interface]\nListenPort = 51900\n").unwrap();
    let out = initialised(&fake, &settings, &here);
    assert_eq!(state_of(&fake)["networks"], serde_json::json!([]), "{out}");
    assert!(
        out.contains("wg0.conf") && out.contains("no new network"),
        "{out}"
    );
}

#[test]
fn init_beside_a_file_takes_the_consent_for_another_firewall() {
    let fake = fake("takeable-ufw", &[], no_networks);
    let mut here = taken_over_here();
    here.firewalls = || {
        (
            vec!["ufw route allow in on wg0 comment wgrest".to_owned()],
            false,
        )
    };
    let out = initialised(&fake, &Default::default(), &here);
    assert!(
        out.contains("network is taken over:\nufw route allow in on wg0"),
        "{out}"
    );
    assert_eq!(state_of(&fake)["server"]["other_firewalls"], "manage");
}

#[test]
fn a_device_added_without_a_network_is_told_what_to_do() {
    let fake = fake("no-network", &[], |json| {
        no_networks(json);
        json["state"]["server"]["address"] = "192.0.2.10".into();
    });
    let out = refused(&fake, "device add phone --link");
    assert!(out.contains("There is no network yet."), "{out}");
    assert!(out.contains("wgrest network add"), "{out}");
}

#[test]
fn init_says_the_rules_of_another_firewall_before_it_has_them_added() {
    let fake = fake("firewalls", &[], no_networks);
    let mut here = empty_server();
    here.firewalls = || (vec!["ufw allow 51820/udp comment wgrest".to_owned()], false);
    let out = initialised(&fake, &Default::default(), &here);
    assert!(
        out.contains("\nufw allow 51820/udp comment wgrest\n"),
        "{out}"
    );
    assert!(said(&fake, "check --bundle").contains("engine"));
    let state = state_of(&fake);
    assert_eq!(state["server"]["other_firewalls"], "manage");
}

#[test]
fn init_in_a_container_only_says_the_rules_of_the_host() {
    let fake = fake("host-rules", &[], no_networks);
    let mut here = empty_server();
    here.firewalls = || (vec!["ufw allow 51820/udp comment wgrest".to_owned()], true);
    let out = initialised(&fake, &Default::default(), &here);
    assert!(out.contains("on the host"), "{out}");
    assert_eq!(state_of(&fake)["server"]["other_firewalls"], "ask");
}

#[test]
fn a_preset_password_reaches_the_keeper_and_is_gone_from_the_file() {
    let fake = fake("preset", &[], no_networks);
    let here = empty_server();
    let text = "[Admin]\n# a note\nName = june\nPassword = correct horse battery\n";
    write_setup(&here, text, 0o600);
    let settings = init::read(&here.setup, &|_| None, false).unwrap();
    initialised(&fake, &settings, &here);
    assert_eq!(state_of(&fake)["admins"][0]["name"], "june");
    let left = std::fs::read_to_string(&here.setup).unwrap();
    assert_eq!(left, "[Admin]\n# a note\nName = june\n");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&here.setup).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_container_presets_the_password_of_its_environment_also_beside_a_wrong_proxy() {
    let fake = fake("given", &[], no_networks);
    let here = empty_server();
    let env = |name: &str| match name {
        "WGREST_PASSWORD" => Some(" kept as it is ".to_owned()),
        // The name of a container, not its address.
        "WGREST_PROXY" => Some("dash.example.net traefik".to_owned()),
        _ => None,
    };
    let settings = init::read(&here.setup, &env, true).unwrap();
    let (mut reader, mut out) = (std::io::empty(), Vec::new());
    let mut shell = super::Shell::new(&fake.socket, &mut reader, &mut out);
    let said = init::run(&mut shell, &settings, &here).unwrap_err();
    assert!(format!("{said:?}").contains("WGREST_PROXY="), "{said:?}");
    let state = state_of(&fake);
    assert_eq!(state["admins"][0]["name"], "admin");
    assert_eq!(state["networks"].as_array().unwrap().len(), 1);
    assert!(!here.setup.exists());
}

#[test]
fn a_password_that_is_refused_stays_in_the_file() {
    let fake = fake("short", &[], no_networks);
    let here = empty_server();
    let refused = |text: &str, mode| {
        write_setup(&here, text, mode);
        let settings = init::read(&here.setup, &|_| None, false).unwrap();
        let (mut reader, mut out) = (std::io::empty(), Vec::new());
        let mut shell = super::Shell::new(&fake.socket, &mut reader, &mut out);
        let said = init::run(&mut shell, &settings, &here).unwrap_err();
        assert_eq!(std::fs::read_to_string(&here.setup).unwrap(), text);
        format!("{said:?}")
    };
    refused("[Admin]\nPassword = short\n", 0o600);
    // Nor is one that others on the server could read.
    let said = refused("[Admin]\nPassword = correct horse battery\n", 0o640);
    assert!(said.contains("chmod 600"), "{said}");
    assert_eq!(state_of(&fake)["admins"], serde_json::json!([]));
}

fn write_setup(here: &init::Here, text: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(&here.setup, text).unwrap();
    std::fs::set_permissions(&here.setup, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn state_of(fake: &Fake) -> serde_json::Value {
    let (mut reader, mut out) = (std::io::empty(), Vec::new());
    let mut shell = super::Shell::new(&fake.socket, &mut reader, &mut out);
    serde_json::to_value(shell.state().unwrap()).unwrap()
}

#[test]
fn init_says_how_to_open_the_dashboard_that_firewalld_keeps_to_the_vpn() {
    let fake = fake("zone", &[], no_networks);
    let mut here = empty_server();
    here.firewalls = || {
        let rules = vec!["firewall-cmd --zone=public --add-forward".to_owned()];
        (rules, false)
    };
    let out = initialised(&fake, &Default::default(), &here);
    let wanted = "\nfirewall-cmd --permanent --zone=public --add-port=443/tcp\n";
    assert!(out.contains(wanted), "{out}");
}

#[test]
fn a_port_that_only_a_nat_rule_holds_is_taken() {
    // Docker without its proxy, as `iptables-save` and `nft list ruleset` print it.
    let rules = "\
-A DOCKER ! -i br-1 -p udp -m udp --dport 51820 -j DNAT --to-destination 172.18.0.2:51820
-A DOCKER -p udp -m multiport --dports 51830,51840:51841 -j REDIRECT --to-ports 9
-A DOCKER -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.18.0.2:80
-A INPUT -p udp -m udp --dport 500 -j ACCEPT
  iifname != \"br-1\" udp dport 51821 counter packets 0 bytes 0 dnat to 172.18.0.2:51820
  ip protocol udp udp dport { 51850, 51860-51861 } counter redirect to :9
  udp dport 53 counter accept
";
    let held: Vec<u16> = init::nat_ports(rules).collect();
    let wanted = [51820, 51830, 51840, 51841, 51821, 51850, 51860, 51861];
    assert_eq!(held, wanted);
}

#[test]
fn a_network_that_is_looked_after_already_or_is_not_there() {
    let fake = fake("adopt", &[], |_| {});
    let again = said(&fake, "network adopt wg0");
    assert!(again.contains("already looks after wg0"), "{again}");
    assert!(said(&fake, "apply wg0").contains("Nothing was changed"));
    for line in [
        "network adopt wg9",
        "apply wg9",
        "network set wg9 --port 4000",
    ] {
        let said = refused(&fake, line);
        assert!(!said.contains("device"), "{line}: {said}");
    }
}

#[test]
fn a_kernel_without_ipv6_is_said_by_the_check_and_shows_no_ipv6_address() {
    let fake = fake("no-six", &[], |json| {
        let server = &mut json["state"]["server"];
        server["no_ipv6"] = true.into();
        server["listen"] = "[fd00::1]:8443".into();
        server["certificate"] = "own".into();
        server["reachable"] = "anywhere".into();
    });
    // No fault says it: the check works it out from the settings.
    let out = refused(&fake, "check");
    assert!(
        out.contains("page: ") && out.contains("192.0.2.1:8443") && out.contains("[::]:8443"),
        "{out}"
    );
    said(&fake, "device add tablet");
    let out = said(&fake, "device show tablet");
    assert!(out.contains(" 10.") && !out.contains(" fd"), "{out}");
}

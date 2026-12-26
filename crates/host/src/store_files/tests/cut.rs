//! The cut test: a save is stopped after its n-th disk operation, or gets "no space" from there
//! on, for every n and every kind of change. Then the old state or the new one is there.

use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use wgrest_core::change::{change, write};
use wgrest_core::conf;
use wgrest_core::model::*;
use wgrest_core::tunnel::{Now, SecretKey};
use wgrest_core::wire::{Ctx, ForestVpnCtx, WayIn};

use super::super::{FileStore, TEMP};
use crate::seams::{Loaded, Store};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Break {
    /// The process ends: nothing more is done.
    Stop,
    /// The disk takes no new byte.
    Full,
}

#[derive(Default)]
struct Plan {
    done: Vec<String>,
    from: Option<(usize, Break)>,
}

thread_local!(static PLAN: RefCell<Plan> = RefCell::default());

/// Called before every operation that changes the disk.
pub(in crate::store_files) fn hit(what: &str, path: &Path) -> io::Result<()> {
    PLAN.with_borrow_mut(|plan| {
        match plan.from {
            Some((n, Break::Stop)) if plan.done.len() >= n => {
                return Err(io::Error::other("cut"));
            }
            Some((n, Break::Full))
                if plan.done.len() >= n && matches!(what, "create" | "write" | "mkdir") =>
            {
                return Err(io::ErrorKind::StorageFull.into());
            }
            _ => {}
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        plan.done.push(format!("{what} {name}"));
        Ok(())
    })
}

fn arm(from: Option<(usize, Break)>) {
    PLAN.set(Plan {
        done: Vec::new(),
        from,
    });
}

fn done() -> Vec<String> {
    PLAN.with_borrow(|plan| plan.done.clone())
}

fn key(n: u8) -> SecretKey {
    SecretKey::new([n; 32])
}

fn public(n: u8) -> wgrest_core::tunnel::PublicKey {
    key(n).public().unwrap()
}

fn wg(n: u8, port: u16, peers: &str) -> String {
    format!(
        "[Interface]\n# Adopted = none\nPrivateKey = {}\nAddress = 10.0.{n}.1/24\nListenPort = {port}\n{peers}",
        wgrest_core::tunnel::base64_key(key(n).expose())
    )
}

const SECRET: Hash = Hash([9; 32]);
const NOW: u64 = 1_800_000_000;

/// The files before every change: two networks, devices in every admission, the settings with
/// an admin and a token, and a provider's exit.
fn files() -> Vec<(&'static str, String)> {
    let mut peers = format!(
        "[Peer]\n# Id = aaaaaaaa\n# Name = phone\n# Person = Rosa\nPublicKey = {}\nAllowedIPs = 10.0.1.2/32\n",
        public(11)
    );
    peers += &format!(
        "#~ [Peer]\n#~ # Id = bbbbbbbb\n#~ # Name = guest\n#~ # State = waiting\n#~ # Setup = {SECRET} until 2099-01-01T00:00:00Z\n#~ AllowedIPs = 10.0.1.3/32\n"
    );
    peers += &format!(
        "[Peer]\n# Id = cccccccc\n# Name = old\n# Ends = 2020-01-01T00:00:00Z\nPublicKey = {}\nAllowedIPs = 10.0.1.4/32\n",
        public(12)
    );
    peers += &format!(
        "#~ [Peer]\n#~ # Id = dddddddd\n#~ # Name = tablet\n#~ # State = paused\n#~ # OldAddress = vpn.example.net:1 since 2026-01-01T00:00:00Z\n#~ PublicKey = {}\n#~ AllowedIPs = 10.0.1.5/32\n",
        public(13)
    );
    let stopped = wg(2, 51821, "").replace("[Interface]\n", "[Interface]\n# Stopped = yes\n");
    let settings = format!(
        "[Server]\n# Address = vpn.example.net\n\n[Admin]\n# Name = rosa\n# Password = pbkdf2-sha256$100000${}${}\n\n[Admin]\n# Name = eve\n# Setup = {SECRET} until 2099-01-01T00:00:00Z\n\n[Token]\n# Name = one\n# Kind = all\n# Hash = {SECRET}\n# Made = 1800000000\n",
        "00".repeat(16),
        "00".repeat(32),
    );
    let exit = format!(
        "[Interface]\n# Name = provider\nPrivateKey = {}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.7:51820\n",
        wgrest_core::tunnel::base64_key(key(30).expose()),
        public(31),
    );
    vec![
        ("etc/wireguard/wg0.conf", wg(1, 51820, &peers)),
        ("etc/wireguard/wg1.conf", stopped),
        ("etc/wgrest/wgrest.conf", settings),
        ("etc/wgrest/exits/7101.conf", exit),
    ]
}

fn ctx() -> Ctx {
    Ctx {
        now: Now {
            wall: NOW,
            boot: std::time::Duration::from_secs(100),
        },
        clock_ok: true,
        host: Default::default(),
        random: [5; 64],
        facts: Default::default(),
        way_in: WayIn::Local,
        forestvpn: ForestVpnCtx {
            apps_possible: true,
            openwrt: false,
            engine: true,
            linked: true,
            free: false,
        },
        secret: Hash([8; 32]),
        files: Vec::new(),
        ports: Vec::new(),
    }
}

struct Root(PathBuf);

impl Root {
    fn new(name: &str, extra: &[(&str, String)]) -> Self {
        // Some thousand saves, each with its fsyncs: in memory where there is such a folder.
        let memory = Path::new("/dev/shm");
        let base = if memory.is_dir() {
            memory.to_owned()
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!("wgrest-cut-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for (path, text) in files().iter().chain(extra) {
            let path = dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        Self(dir)
    }

    fn temps(&self) -> Vec<PathBuf> {
        let dirs = [
            "etc/wireguard",
            "etc/wgrest",
            "etc/wgrest/exits",
            "var/lib/wgrest",
        ];
        let all = dirs.iter().flat_map(|d| fs::read_dir(self.0.join(d)));
        all.flatten()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(TEMP))
            .collect()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn found(store: &FileStore) -> Vec<(IfName, Option<String>)> {
    let found = store.found().unwrap();
    let text = |t: Secret| t.expose().to_owned();
    found.into_iter().map(|(n, t)| (n, t.map(text))).collect()
}

fn found_file(store: &FileStore, net: &str) -> FoundFile {
    let name: IfName = net.parse().unwrap();
    let text = store.found().unwrap().into_iter().find(|f| f.0 == name);
    let text = text.expect("found").1;
    let network = text
        .as_ref()
        .and_then(|t| conf::network(&name, t.expose()).ok());
    FoundFile {
        hash: SECRET,
        text,
        network,
        commands: Vec::new(),
    }
}

/// One kind of change: what lies on the disk beside the files, what is done to the files after
/// they are accepted, and the change.
struct Case {
    name: &'static str,
    edit: Option<(&'static str, String)>,
    what: Box<dyn Fn(&FileStore) -> Change>,
}

fn case(name: &'static str, what: Change) -> Case {
    Case {
        name,
        edit: None,
        what: Box::new(move |_| what.clone()),
    }
}

fn id(text: &str) -> DeviceId {
    text.parse().unwrap()
}

fn net(text: &str) -> IfName {
    text.parse().unwrap()
}

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

fn json(text: &str) -> Change {
    serde_json::from_str(text).unwrap()
}

fn hash() -> PasswordHash {
    PasswordHash {
        rounds: 100_000,
        salt: [1; 16],
        hash: [2; 32],
    }
}

fn setup() -> Setup {
    Setup {
        hash: Hash([8; 32]),
        until: NOW + 100,
    }
}

fn backup() -> Bundle {
    let raw = [("wireguard/wg0.conf", wg(1, 51999, ""))]
        .map(|(n, t)| (n.parse().unwrap(), Secret::new(t)));
    Bundle {
        format: Bundle::FORMAT,
        wgrest: "3.0.0".into(),
        made: 1,
        files: raw.into(),
        rest: Default::default(),
    }
}

fn cases() -> Vec<Case> {
    let new_key = public(40);
    let provider = "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.3.0.2/32\n[Peer]\nPublicKey = ERqKQ6kqnv72ZXswKQubsucA/pp+bUguNPG4ERBDI0g=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.8:51820\n";
    let edited = wg(2, 51821, "# by hand\n");
    let mut all = vec![
        case(
            "add_device",
            json(&format!(
                r#"{{"add_device":{{"name":"new","public_key":"{new_key}"}}}}"#
            )),
        ),
        case(
            "edit_device",
            json(r#"{"edit_device":{"id":"aaaaaaaa","etag":"*","edit":{"name":"other"}}}"#),
        ),
        case("pause", Change::Pause(Who::Device(id("aaaaaaaa")))),
        case("resume", Change::Resume(Who::Device(id("dddddddd")))),
        case("remove", Change::Remove(Who::Person("Rosa".into()))),
        case(
            "replace",
            Change::Replace {
                id: id("aaaaaaaa"),
                key: KeyOrLink::Link,
            },
        ),
        case(
            "use_link",
            Change::UseLink {
                code: SECRET,
                key: new_key,
            },
        ),
        case("new_link", Change::NewLink(id("bbbbbbbb"))),
        case("cancel_link", Change::CancelLink(id("bbbbbbbb"))),
        case("end", Change::End(vec![id("cccccccc")])),
        case("add_network", json(r#"{"add_network":{}}"#)),
        case(
            "edit_network",
            json(r#"{"edit_network":{"name":"wg0","etag":"*","edit":{"port":52000}}}"#),
        ),
        case("remove_network", Change::RemoveNetwork(net("wg0"))),
        case("stop", Change::Stop(net("wg0"))),
        case("start", Change::Start(net("wg1"))),
        case(
            "add_exit",
            Change::AddExit(NewExit::File(NewFileExit {
                name: name("second"),
                file: Secret::new(provider.to_owned()),
                when_down: WhenDown::Block,
                devices: vec![id("aaaaaaaa")],
            })),
        ),
        case(
            "edit_exit",
            json(
                r#"{"edit_exit":{"id":"7101","etag":"*","edit":{"when_down":"direct","devices":["aaaaaaaa"],"spend_connection":false}}}"#,
            ),
        ),
        case("remove_exit", json(r#"{"remove_exit":"7101"}"#)),
        case(
            "forestvpn_apps",
            Change::ForestVpnApps {
                on: true,
                spend_connection: true,
            },
        ),
        case(
            "edit_settings",
            json(
                r#"{"edit_settings":{"etag":"*","edit":{"ipv6":false,"address":"new.example.net"}}}"#,
            ),
        ),
        case(
            "set_password",
            Change::SetPassword {
                admin: "rosa".into(),
                hash: hash(),
            },
        ),
        case(
            "set_two_step",
            Change::SetTwoStep {
                admin: "rosa".into(),
                set: Some("JBSWY3DPEHPK3PXP".parse().unwrap()),
            },
        ),
        case("add_admin", json(r#"{"add_admin":{"name":"ann"}}"#)),
        case("remove_admin", Change::RemoveAdmin("eve".into())),
        case(
            "add_token",
            json(r#"{"add_token":{"name":"two","kind":"metrics"}}"#),
        ),
        case("remove_token", Change::RemoveToken("one".into())),
        case(
            "admin_link",
            Change::AdminLink {
                admin: Some(name("rosa")),
                setup: setup(),
            },
        ),
        case(
            "welcome",
            Change::Welcome {
                code: SECRET,
                name: name("eve"),
                password: hash(),
                two_step: None,
            },
        ),
        case(
            "restore",
            Change::Restore {
                bundle: Box::new(backup()),
                commands: false,
            },
        ),
        case(
            "new_address_seen",
            Change::NewAddressSeen(vec![id("dddddddd")]),
        ),
        case("engine_seq", Change::EngineSeq(5)),
    ];
    all.push(Case {
        name: "preset_admin",
        edit: Some(("etc/wgrest/wgrest.conf", "[Server]\n".to_owned())),
        what: Box::new(|_| Change::PresetAdmin {
            name: "rosa".parse().unwrap(),
            password: hash(),
            until: NOW + 100,
        }),
    });
    all.push(Case {
        name: "adopt",
        edit: Some((
            "etc/wireguard/wg2.conf",
            wg(3, 51830, "").replace("# Adopted = none\n", ""),
        )),
        what: Box::new(|store| Change::Adopt {
            file: net("wg2"),
            found: found_file(store, "wg2"),
        }),
    });
    all.push(Case {
        name: "apply",
        edit: Some(("etc/wireguard/wg1.conf", edited.clone())),
        what: Box::new(|store| Change::Apply {
            file: net("wg1"),
            found: found_file(store, "wg1"),
            seen: SECRET,
        }),
    });
    all.push(Case {
        name: "undo",
        edit: Some(("etc/wireguard/wg1.conf", edited)),
        what: Box::new(|_| Change::Undo {
            file: net("wg1"),
            seen: SECRET,
        }),
    });
    all
}

/// Every variant has a case: a new one does not compile until it is named here.
fn kind(change: &Change) -> &'static str {
    use Change::*;
    match change {
        AddDevice(_) => "add_device",
        EditDevice { .. } => "edit_device",
        Pause(_) => "pause",
        Resume(_) => "resume",
        Remove(_) => "remove",
        Replace { .. } => "replace",
        UseLink { .. } => "use_link",
        NewLink(_) => "new_link",
        CancelLink(_) => "cancel_link",
        End(_) => "end",
        AddNetwork(_) => "add_network",
        EditNetwork { .. } => "edit_network",
        RemoveNetwork(_) => "remove_network",
        Stop(_) => "stop",
        Start(_) => "start",
        Adopt { .. } => "adopt",
        AddExit(_) => "add_exit",
        EditExit { .. } => "edit_exit",
        RemoveExit(_) => "remove_exit",
        ForestVpnApps { .. } => "forestvpn_apps",
        EditSettings { .. } => "edit_settings",
        SetPassword { .. } => "set_password",
        SetTwoStep { .. } => "set_two_step",
        AddAdmin(_) => "add_admin",
        RemoveAdmin(_) => "remove_admin",
        AddToken(_) => "add_token",
        RemoveToken(_) => "remove_token",
        Apply { .. } => "apply",
        Undo { .. } => "undo",
        Restore { .. } => "restore",
        AdminLink { .. } => "admin_link",
        Welcome { .. } => "welcome",
        PresetAdmin { .. } => "preset_admin",
        NewAddressSeen(_) => "new_address_seen",
        EngineSeq(_) => "engine_seq",
    }
}

/// The files accepted, then the edit of the case: what the keeper saves from, and to what.
fn prepare(case: &Case, root: &Root) -> (FileStore, Loaded, Loaded, Bundle) {
    let mut store = FileStore::at(&root.0);
    let loaded = store.load().unwrap();
    assert_eq!(loaded.broken, [], "{}", case.name);
    if let Some((path, text)) = &case.edit {
        fs::write(root.0.join(path), text).unwrap();
        // A settings file is taken as it is; a network's file is found.
        if path.ends_with("wgrest.conf") {
            store.load().unwrap();
        }
    }
    let loaded = if case.name == "preset_admin" {
        store.load().unwrap()
    } else {
        loaded
    };
    let what = (case.what)(&store);
    assert_eq!(kind(&what), case.name);
    let new =
        change(&loaded.state, &what, &ctx()).unwrap_or_else(|e| panic!("{}: {e:?}", case.name));
    let to = write(&loaded.raw, &loaded.state, &new, &what)
        .unwrap_or_else(|e| panic!("{}: {e:?}", case.name));
    // To apply, undo or adopt is to save from the found text.
    let mut from = loaded.clone();
    for (network, text) in store.found().unwrap() {
        let file = BundleFile::WireGuard(network);
        match text {
            Some(text) => from.raw.files.insert(file, text),
            None => from.raw.files.remove(&file),
        };
    }
    (store, from, loaded, to)
}

#[test]
fn every_change_is_saved_whole_or_not_at_all() {
    for case in cases() {
        let root = Root::new(case.name, &[]);
        let (mut store, from, old, to) = prepare(&case, &root);
        let found_before = found(&store);
        arm(None);
        let new = store.save(&from, &to).unwrap();
        let operations = done();
        let found_after = found(&store);
        assert_ne!(
            (&old.state, &found_before),
            (&new.state, &found_after),
            "{}: nothing to see",
            case.name
        );
        // Each new file is on the disk before it takes a name, and the folder after.
        for (at, op) in operations.iter().enumerate() {
            if let Some(name) = op.strip_prefix("rename ") {
                let written = format!("fsync {name}{}", TEMP);
                let old_name = name == "accepted.json";
                assert!(
                    old_name || operations[..at].contains(&written),
                    "{}: {operations:?}",
                    case.name
                );
            }
        }
        for (n, how) in (0..operations.len()).flat_map(|n| [(n, Break::Stop), (n, Break::Full)]) {
            let root = Root::new(case.name, &[]);
            let (mut store, from, _, to) = prepare(&case, &root);
            arm(Some((n, how)));
            let result = store.save(&from, &to);
            let said = format!("{} at {n} ({})", case.name, operations[n]);
            let mut after = FileStore::at(&root.0);
            // A disk that takes nothing holds no start up, and what was saved is what runs.
            arm(Some((0, Break::Full)));
            let on_full = after.load().unwrap_or_else(|e| panic!("{said}: {e:?}"));
            let stamp = after.stamp().unwrap();
            arm(None);
            let unfinished = root.0.join("var/lib/wgrest/next.json").exists();
            assert_eq!(
                after.stamp().unwrap() != stamp,
                unfinished,
                "{said}: tried again"
            );
            let loaded = after.load().unwrap();
            assert_eq!(on_full.state, loaded.state, "{said}");
            assert_eq!(root.temps(), Vec::<PathBuf>::new(), "{said}");
            // Both halves are of the same side: no file counts as changed outside.
            let is = (&loaded.state, &found(&after));
            let is_new = is == (&new.state, &found_after);
            assert!(is_new || is == (&old.state, &found_before), "{said}");
            // What was refused does not come back, what was said to be saved stays.
            if how == Break::Full {
                assert_eq!(result.is_ok(), is_new, "{said}");
            }
        }
    }
}

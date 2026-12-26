use std::cell::RefCell;
use std::os::unix::fs::PermissionsExt;

use wgrest_core::model::Secret;

use super::*;

const NET: &str = "config interface 'lan'
\toption proto 'pppoe'
\toption password 'not-ours
config interface inside a value'

config interface 'wgrest_wg0'
\toption proto 'wireguard'
\toption private_key 'SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTY='
\toption listen_port '51820'
\tlist addresses '10.86.12.1/24'

# the provider's line
config interface 'wan'
\toption proto 'dhcp'
";

const PEER: &str = "
config wireguard_wgrest_wg0 'wgrest_k7m2q9x4'
\toption description 'Blue laptop'
\toption public_key 'SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTc='
\tlist allowed_ips '10.86.12.3/32'
";

const FIREWALL: &str = "config zone 'lan'
\toption name 'lan'
";

const SETTINGS: &str = "config server 'server'
\toption wgrest_address 'vpn.example.net'
";

struct Router(PathBuf);

impl Router {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wgrest-uci-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        let router = Self(dir);
        router.put("etc/config/network", NET);
        router.put("etc/config/firewall", FIREWALL);
        router.put("etc/config/wgrest", SETTINGS);
        router.program("ubus", "");
        router.program("fw4", "");
        router
    }

    /// A stand-in that notes how it was called; `also` runs after that.
    fn program(&self, name: &str, also: &str) {
        let path = self.0.join(name);
        let log = self.0.join("calls").display().to_string();
        let text = format!("#!/bin/sh\necho {name} \"$@\" >>{log}\n{also}\n");
        fs::write(&path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn put(&self, path: &str, text: &str) {
        fs::write(self.0.join(path), text).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.0.join(path)).unwrap_or_default()
    }

    fn calls(&self) -> String {
        let calls = self.read("calls");
        let _ = fs::remove_file(self.0.join("calls"));
        calls
    }

    fn store(&self) -> UciStore {
        let program = |name| self.0.join(name).display().to_string();
        UciStore::at(&self.0, program("ubus"), program("fw4"))
    }

    /// The three files, as they are.
    fn files(&self) -> [String; 3] {
        ["network", "firewall", "wgrest"].map(|f| self.read(&format!("etc/config/{f}")))
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text<'a>(loaded: &'a Loaded, file: &str) -> &'a str {
    let file: BundleFile = file.parse().unwrap();
    loaded.raw.files.get(&file).map_or("", Secret::expose)
}

fn with(loaded: &Loaded, file: &str, text: String) -> Bundle {
    let mut to = loaded.raw.clone();
    to.files.insert(file.parse().unwrap(), Secret::new(text));
    to
}

fn add_device(loaded: &Loaded) -> Bundle {
    let network = format!("{}{PEER}", text(loaded, "uci/network"));
    with(loaded, "uci/network", network)
}

#[test]
fn only_our_sections_are_read_and_a_router_is_always_a_router() {
    let router = Router::new("read");
    let loaded = router.store().load().unwrap();
    let network = text(&loaded, "uci/network");
    assert!(
        network.starts_with("config interface 'wgrest_wg0'"),
        "{network}"
    );
    assert!(!network.contains("not-ours") && !network.contains("'wan'"));
    assert_eq!(text(&loaded, "uci/firewall"), "");
    assert_eq!(text(&loaded, "uci/wgrest"), SETTINGS);
    assert_eq!(loaded.state.networks.len(), 1);
    assert_eq!(loaded.broken, []);
    assert_eq!(router.store().found().unwrap(), []);

    // Nothing of ours yet, and not one file: still the files of a router.
    for file in ["network", "firewall", "wgrest"] {
        fs::remove_file(router.0.join("etc/config").join(file)).unwrap();
    }
    let empty = router.store().load().unwrap();
    assert!(empty.raw.files.contains_key(&BundleFile::UciNetwork));
    assert_eq!(router.files(), ["", "", ""]);
}

#[test]
fn a_new_device_leaves_every_other_section_and_the_interface_alone() {
    let router = Router::new("device");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let saved = store.save(&loaded, &add_device(&loaded)).unwrap();
    assert_eq!(
        saved.state.networks[0].devices[0].name.as_str(),
        "Blue laptop"
    );
    let network = router.read("etc/config/network");
    // Before ours, and after it with the comment that leads up to it.
    let (before, ours) = NET.split_once("config interface 'wgrest_wg0'").unwrap();
    let after = &ours[ours.find("# the").unwrap()..];
    assert!(
        network.starts_with(before) && network.ends_with(after),
        "{network}"
    );
    assert!(network.contains("Blue laptop"));
    assert_eq!(router.read("etc/config/firewall"), FIREWALL);
    // netifd is not told: on a start of the interface it would cut everybody.
    assert_eq!(router.calls(), "");
    assert_eq!(router.store().load().unwrap().revision, saved.revision);
    let mode = fs::metadata(router.0.join("etc/config/network")).unwrap();
    assert_eq!(mode.permissions().mode() & 0o044, 0o044, "the mode is kept");
}

#[test]
fn a_changed_interface_brings_its_zone_and_both_are_reloaded() {
    let router = Router::new("zone");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let port = text(&loaded, "uci/network").replace("'51820'", "'51999'");
    let saved = store
        .save(&loaded, &with(&loaded, "uci/network", port))
        .unwrap();
    let firewall = router.read("etc/config/firewall");
    assert!(firewall.starts_with(FIREWALL), "{firewall}");
    for line in [
        "config zone 'wgrest_wg0'",
        "list network 'wgrest_wg0'",
        "config forwarding 'wgrest_wg0_wan'",
        "config forwarding 'wgrest_wg0_lan'",
        "option dest_port '51999'",
    ] {
        assert!(firewall.contains(line), "{line}: {firewall}");
    }
    let calls = router.calls();
    for call in ["fw4 check", "ubus call network reload", "fw4 -q reload"] {
        assert!(calls.contains(call), "{call}: {calls}");
    }
    // A network that goes takes its zone with it, and nobody else's.
    store
        .save(&saved, &with(&saved, "uci/network", String::new()))
        .unwrap();
    assert_eq!(
        router.read("etc/config/firewall").trim_end(),
        FIREWALL.trim_end()
    );
    assert!(!router.read("etc/config/network").contains("wgrest"));
    assert!(router.read("etc/config/network").contains("not-ours"));
}

#[test]
fn a_firewall_that_fw4_refuses_stays_as_it_was() {
    let router = Router::new("fw4");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let port = text(&loaded, "uci/network").replace("'51820'", "'51999'");
    let to = with(&loaded, "uci/network", port);
    // Broken already: nothing is written.
    router.program("fw4", "exit 1");
    let before = router.files();
    let refused = Err(StoreError::Refused(Code::NotApplied));
    assert_eq!(store.save(&loaded, &to), refused);
    assert_eq!(router.files(), before);
    // Refused only with our rules in it: taken out again.
    let firewall = router.0.join("etc/config/firewall").display().to_string();
    router.program("fw4", &format!("! grep -q wgrest {firewall}"));
    assert_eq!(store.save(&loaded, &to), refused);
    assert_eq!(router.store().load().unwrap().revision, loaded.revision);
    assert!(!router.read("etc/config/firewall").contains("wgrest"));
}

#[test]
fn an_edit_in_our_sections_stops_the_save_and_one_elsewhere_does_not() {
    let router = Router::new("edit");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let stamp = store.stamp().unwrap();
    let foreign = NET.replace("'dhcp'", "'static'");
    router.put("etc/config/network", &foreign);
    assert_ne!(store.stamp().unwrap(), stamp, "a LuCI edit is seen");
    store.save(&loaded, &add_device(&loaded)).unwrap();
    assert!(router.read("etc/config/network").contains("'static'"));

    let loaded = store.load().unwrap();
    let edited = router.read("etc/config/network").replace("Blue", "Green");
    router.put("etc/config/network", &edited);
    let to = with(&loaded, "uci/network", String::new());
    assert_eq!(store.save(&loaded, &to), Err(StoreError::ChangedOnDisk));
    assert_eq!(router.read("etc/config/network"), edited);
}

#[test]
fn nothing_is_written_while_the_undo_clock_of_luci_runs() {
    let router = Router::new("pending");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let clock = router.0.join("var/run/rpcd/snapshot-files");
    fs::create_dir_all(&clock).unwrap();
    fs::write(clock.join("system"), "").unwrap();
    let before = router.files();
    let to = add_device(&loaded);
    assert_eq!(store.save(&loaded, &to), Err(StoreError::Pending));
    assert_eq!(router.files(), before);
    // The folder alone, as 25.12 leaves it, is no clock.
    fs::remove_file(clock.join("system")).unwrap();
    store.save(&loaded, &to).unwrap();
}

#[test]
fn what_was_held_is_put_back_after_a_restart_and_not_before() {
    let router = Router::new("hold");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    store.hold(Some(&loaded)).unwrap();
    store.save(&loaded, &add_device(&loaded)).unwrap();
    // The same keeper reads again while the change waits.
    assert!(text(&store.load().unwrap(), "uci/network").contains("Blue"));
    let back = router.store().load().unwrap();
    assert_eq!(back.revision, loaded.revision);
    assert!(!router.0.join("etc/wgrest/undo.json").exists());
    assert!(router.read("etc/config/network").contains("not-ours"));

    // A change that was confirmed stays.
    let mut store = router.store();
    let loaded = store.load().unwrap();
    store.hold(Some(&loaded)).unwrap();
    store.save(&loaded, &add_device(&loaded)).unwrap();
    store.hold(None).unwrap();
    assert!(text(&router.store().load().unwrap(), "uci/network").contains("Blue"));
}

#[test]
fn an_exit_is_a_file_of_its_own() {
    let router = Router::new("exit");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let name = "exits/7101.conf";
    let saved = store
        .save(&loaded, &with(&loaded, name, "[Interface]\n".into()))
        .unwrap();
    assert_eq!(text(&saved, name), "[Interface]\n");
    assert_eq!(router.read("etc/wgrest/exits/7101.conf"), "[Interface]\n");
    let mut to = saved.raw.clone();
    to.files.remove(&name.parse().unwrap());
    store.save(&saved, &to).unwrap();
    assert!(!router.0.join("etc/wgrest/exits/7101.conf").exists());
    // A WireGuard file has no place on a router.
    let to = with(&loaded, "wireguard/wg0.conf", String::new() + "x");
    assert_eq!(store.save(&loaded, &to), Err(StoreError::NotReady));
}

/// `uci` holds a lock on the file from before it reads it until its new one is in place.
#[test]
fn a_commit_of_uci_that_runs_is_waited_for_and_neither_edit_is_lost() {
    let router = Router::new("lock");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let path = router.0.join("etc/config/network");
    let held = fs::File::open(&path).unwrap();
    held.lock().unwrap();
    let uci = std::thread::spawn(move || {
        let edited = fs::read_to_string(&path).unwrap().replace("dhcp", "static");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let new = path.with_file_name(".network.uci");
        fs::write(&new, edited).unwrap();
        fs::rename(new, path).unwrap();
        drop(held);
    });
    let saved = store.save(&loaded, &add_device(&loaded)).unwrap();
    uci.join().unwrap();
    let network = router.read("etc/config/network");
    assert!(network.contains("'static'"), "theirs: {network}");
    assert!(network.contains("Blue laptop"), "ours: {network}");
    assert!(text(&saved, "uci/network").contains("Blue laptop"));
}

#[test]
fn an_edit_elsewhere_while_ours_is_written_is_not_lost() {
    let router = Router::new("meanwhile");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let (dir, mut done) = (router.0.clone(), false);
    MEANWHILE.set(Some(Box::new(move |what, path| {
        let saved = dir.join("etc/wgrest/next.json").exists();
        if saved && !done && what == "write" && path.ends_with("new.uci-network") {
            done = true;
            fs::write(
                dir.join("etc/config/network"),
                NET.replace("dhcp", "static"),
            )
            .unwrap();
        }
    })));
    store.save(&loaded, &add_device(&loaded)).unwrap();
    MEANWHILE.set(None);
    let network = router.read("etc/config/network");
    assert!(network.contains("'static'"), "theirs: {network}");
    assert!(network.contains("Blue laptop"), "ours: {network}");
}

#[test]
fn an_edit_that_cannot_be_read_changes_nothing_until_it_is_mended() {
    let router = Router::new("broken");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let good = store.save(&loaded, &add_device(&loaded)).unwrap();
    for (file, right, wrong) in [
        (
            "network",
            "SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTc=",
            "x",
        ),
        ("network", "Blue laptop'", "Blue laptop"),
        ("wgrest", "config server", "config server 'a' 'b'"),
    ] {
        let path = format!("etc/config/{file}");
        let before = router.read(&path);
        let broken = before.replace(right, wrong);
        router.put(&path, &broken);
        let now = store.load().unwrap();
        // One wrong line cuts nobody, and says where it is.
        assert_eq!(now.state, good.state, "{file} {wrong}");
        assert_eq!(now.broken.len(), 1, "{file} {wrong}");
        // It is not written over.
        let to = with(&now, &format!("uci/{file}"), String::new());
        assert_eq!(store.save(&now, &to), Err(StoreError::ChangedOnDisk));
        assert_eq!(router.read(&path), broken);
        router.put(&path, &before.replace("Blue", "Green"));
        let mended = store.load().unwrap();
        assert_eq!(mended.broken, []);
        router.put(&path, &before);
        assert_eq!(store.load().unwrap().state, good.state);
    }
}

#[test]
fn a_port_that_luci_changed_is_opened_once_luci_has_kept_it() {
    let router = Router::new("follow");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    // A save with our zone in it.
    let port = text(&loaded, "uci/network").replace("51820", "51999");
    store
        .save(&loaded, &with(&loaded, "uci/network", port))
        .unwrap();
    router.calls();
    let clock = router.0.join("var/run/rpcd/snapshot-files");
    fs::create_dir_all(&clock).unwrap();
    fs::write(clock.join("network"), "").unwrap();
    let edited = router.read("etc/config/network").replace("51999", "53000");
    router.put("etc/config/network", &edited);
    let seen = store.load().unwrap();
    assert_eq!(seen.state.networks[0].port, 53000);
    assert!(router.read("etc/config/firewall").contains("'51999'"));
    let stamp = store.stamp().unwrap();
    fs::remove_file(clock.join("network")).unwrap();
    assert_ne!(store.stamp().unwrap(), stamp, "the clock's end is seen");
    let kept = store.load().unwrap();
    let firewall = router.read("etc/config/firewall");
    assert!(firewall.contains("'53000'") && !firewall.contains("'51999'"));
    assert_eq!(
        text(&kept, "uci/firewall"),
        text(&store.load().unwrap(), "uci/firewall")
    );
    let calls = router.calls();
    assert!(
        calls.contains("fw4 -q reload") && !calls.contains("ubus"),
        "{calls}"
    );
}

#[test]
fn what_goes_back_is_the_zone_as_a_person_had_changed_it() {
    let router = Router::new("zone-back");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let port = |of: &Loaded, to: &str| {
        let port = of.state.networks[0].port.to_string();
        with(
            of,
            "uci/network",
            text(of, "uci/network").replace(&port, to),
        )
    };
    store.save(&loaded, &port(&loaded, "51999")).unwrap();
    let firewall = router.read("etc/config/firewall");
    let shut = firewall.replace("option dest 'lan'", "option dest 'wan'");
    assert_ne!(shut, firewall);
    router.put("etc/config/firewall", &shut);
    let old = store.load().unwrap();
    let changed = store.save(&old, &port(&old, "52000")).unwrap();
    store.save(&changed, &old.raw).unwrap();
    assert_eq!(router.read("etc/config/firewall"), shut);
}

#[test]
fn nothing_is_put_back_while_the_undo_clock_of_luci_runs() {
    let router = Router::new("back-pending");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    store.hold(Some(&loaded)).unwrap();
    store.save(&loaded, &add_device(&loaded)).unwrap();
    let clock = router.0.join("var/run/rpcd/snapshot-files");
    fs::create_dir_all(&clock).unwrap();
    fs::write(clock.join("network"), "").unwrap();
    // LuCI would bring back what is put back here, and the copy would be gone.
    assert_eq!(router.store().load(), Err(StoreError::Pending));
    fs::remove_file(clock.join("network")).unwrap();
    assert_eq!(router.store().load().unwrap().revision, loaded.revision);
}

#[test]
fn a_copy_that_cannot_be_dropped_is_still_held() {
    let router = Router::new("hold-fails");
    let mut store = router.store();
    let loaded = store.load().unwrap();
    store.hold(Some(&loaded)).unwrap();
    store.save(&loaded, &add_device(&loaded)).unwrap();
    DISK.set((Vec::new(), Some((0, Failure::Cut))));
    assert!(store.hold(None).is_err());
    DISK.take();
    assert!(text(&store.load().unwrap(), "uci/network").contains("Blue"));
}

#[test]
fn a_comment_above_our_sections_stays() {
    let router = Router::new("comment");
    let network = NET.replace(
        "config interface 'wgrest_wg0'",
        "# config interface 'old'\n#\toption proto 'static'\n\nconfig interface 'wgrest_wg0'",
    );
    router.put("etc/config/network", &network);
    let mut store = router.store();
    let loaded = store.load().unwrap();
    let saved = store.save(&loaded, &add_device(&loaded)).unwrap();
    let old = "# config interface 'old'\n#\toption proto 'static'\n";
    assert!(router.read("etc/config/network").contains(old));
    store
        .save(&saved, &with(&saved, "uci/network", String::new()))
        .unwrap();
    assert!(router.read("etc/config/network").contains(old));
}

/// How the disk fails from the n-th operation on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Failure {
    /// The process is gone: nothing more happens.
    Cut,
    /// No space: nothing new is written; renaming and removing still work.
    Full,
}

/// The operations so far, and from which one on the disk fails.
type Disk = (Vec<String>, Option<(usize, Failure)>);

type Meanwhile = Option<Box<dyn FnMut(&str, &Path)>>;

thread_local! {
    static DISK: RefCell<Disk> = Default::default();
    /// What somebody else does right before a step.
    static MEANWHILE: RefCell<Meanwhile> = Default::default();
}

pub(super) fn disk(what: &str, path: &Path) -> io::Result<()> {
    MEANWHILE.with_borrow_mut(|m| m.iter_mut().for_each(|other| other(what, path)));
    DISK.with_borrow_mut(|(done, fail)| {
        let n = done.len();
        done.push(format!("{what} {}", path.display()));
        match *fail {
            Some((at, Failure::Cut)) if n >= at => Err(io::Error::other("cut")),
            Some((at, Failure::Full)) if n >= at && what == "write" => {
                Err(io::ErrorKind::StorageFull.into())
            }
            _ => Ok(()),
        }
    })
}

#[test]
fn a_save_that_is_cut_at_any_point_gives_the_old_state_or_the_new_one() {
    // Three files and a new exit at once.
    let save = |router: &Router, fail| {
        let mut store = router.store();
        let loaded = store.load().unwrap();
        let network = format!("{}{PEER}", text(&loaded, "uci/network")).replace("51820", "1234");
        let mut to = with(&loaded, "uci/network", network);
        let settings = SETTINGS.replace("vpn.", "new.");
        to.files
            .insert(BundleFile::UciWgrest, Secret::new(settings));
        let exit = "exits/7101.conf".parse().unwrap();
        to.files.insert(exit, Secret::new("[Interface]\n".into()));
        DISK.set((Vec::new(), fail));
        let result = store.save(&loaded, &to);
        let (done, _) = DISK.take();
        (loaded, result, done)
    };

    let whole = Router::new("whole");
    let (old, saved, done) = save(&whole, None);
    let saved = saved.unwrap();
    let new = saved.revision;
    // Each rename comes after the file it moves was written down to the disk.
    for (i, op) in done.iter().enumerate() {
        if let Some(path) = op.strip_prefix("rename ") {
            assert!(done[..i].contains(&format!("write {path}")), "{done:#?}");
        }
    }

    for failure in [Failure::Cut, Failure::Full] {
        for (n, op) in done.iter().enumerate() {
            let router = Router::new(&format!("cut-{n}-{failure:?}"));
            let (_, result, _) = save(&router, Some((n, failure)));
            let mut store = router.store();
            let after = store.load().unwrap();
            let at = format!("{failure:?} at {n} ({op})");
            assert!(
                after.revision == old.revision || after.revision == new,
                "{at}"
            );
            // Nothing is unreadable that was not so before or is not so after a whole save.
            let as_whole = if after.revision == new { &saved } else { &old };
            assert_eq!(after.broken, as_whole.broken, "{at}");
            assert_eq!(store.found().unwrap(), [], "{at}");
            // What was refused stays away, and what was accepted is there.
            match result {
                Err(_) if failure == Failure::Full => {
                    assert_eq!(after.revision, old.revision, "{at}")
                }
                Ok(said) => {
                    assert_eq!(after.revision, new, "{at}");
                    // The keeper goes by the answer: a pause has to hold from now on.
                    assert_eq!(said.revision, new, "{at}");
                }
                Err(_) => {}
            }
            assert!(
                router.read("etc/config/network").contains("not-ours"),
                "{at}"
            );
            let left = fs::read_dir(router.0.join("etc/wgrest"))
                .into_iter()
                .flatten()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|n| n.starts_with("new.") || n == "next.json");
            assert_eq!(left.collect::<Vec<_>>(), Vec::<String>::new(), "{at}");
        }
    }
}

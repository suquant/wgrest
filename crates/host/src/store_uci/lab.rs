//! `UciStore` on a real router, with its own `uci`, netifd and fw4. `tests/lab/openwrt/run.sh`
//! copies the test program to the router, runs one of these at a time and looks at the machine
//! after each. The changes are made by `core`, as the keeper makes them.

use std::process::Command;
use std::time::Duration;

use wgrest_core::change::{change, write};
use wgrest_core::model::{Change, EngineKind, Hash, KeyOrLink, NewDevice, NewNetwork};
use wgrest_core::tunnel::Now;
use wgrest_core::wire::{Ctx, WayIn};

use super::*;

/// Made up, as in tests/contract.
const FIRST: &str = "J5lQOTrINoHqX87PtidpqUnh4mu934C3cTQHbpeT8ww=";
const THIRD: &str = "SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IGtleSAxMjM0NTY=";
const SECOND: &str = "ERqKQ6kqnv72ZXswKQubsucA/pp+bUguNPG4ERBDI0g=";

fn ctx() -> Ctx {
    let mut ctx = Ctx {
        now: Now {
            wall: 1_800_000_000,
            boot: Duration::ZERO,
        },
        clock_ok: true,
        host: Default::default(),
        random: std::array::from_fn(|i| i as u8 * 3 + 1),
        facts: Default::default(),
        way_in: WayIn::Local,
        forestvpn: Default::default(),
        secret: Hash([7; 32]),
        files: Vec::new(),
        ports: Vec::new(),
    };
    ctx.facts.openwrt = true;
    ctx.forestvpn.engine = true;
    ctx
}

fn changed(store: &mut UciStore, from: &Loaded, what: Change) -> Result<Loaded, StoreError> {
    let new = change(&from.state, &what, &ctx()).unwrap();
    let to = write(&from.raw, &from.state, &new, &what).unwrap();
    let saved = store.save(from, &to)?;
    assert_eq!(saved.broken, []);
    assert_eq!(saved.state, new);
    Ok(saved)
}

fn network(engine: EngineKind) -> Change {
    Change::AddNetwork(NewNetwork {
        engine,
        ..Default::default()
    })
}

fn device(name: &str, key: &str) -> Change {
    Change::AddDevice(NewDevice {
        name: name.parse().unwrap(),
        network: Some("wgrest_wg0".parse().unwrap()),
        person: None,
        note: None,
        access: Default::default(),
        dns: Default::default(),
        exit: None,
        ends: None,
        site_lan: Vec::new(),
        key: KeyOrLink::Key(key.to_owned().try_into().unwrap()),
    })
}

fn sh(command: &str) -> String {
    let out = Command::new("sh").args(["-c", command]).output().unwrap();
    String::from_utf8(out.stdout).unwrap()
}

/// The state that `uci export` prints is the state that was read from the files.
fn uci_says_the_same(loaded: &Loaded) {
    let mut bundle = loaded.raw.clone();
    let network = sh("uci export network");
    assert!(network.contains("wgrest_"), "{network}");
    for (file, name) in [
        (BundleFile::UciNetwork, "network"),
        (BundleFile::UciWgrest, "wgrest"),
    ] {
        let text = sh(&format!("uci export {name}"));
        bundle.files.insert(file, Secret::new(text));
    }
    let (state, broken) = conf::state(&bundle);
    assert_eq!(broken, []);
    assert_eq!(state.networks, loaded.state.networks);
}

/// A network with a device, one that waits for fvpnq, and an exit's file.
#[test]
#[ignore = "needs an OpenWrt router: tests/lab/openwrt/run.sh"]
fn lab_adds_what_a_router_holds() {
    let mut store = UciStore::default();
    let mut loaded = store.load().unwrap();
    assert_eq!(loaded.state.networks, []);
    // No network is made before devices have an address to dial.
    let mut to = loaded.raw.clone();
    let settings = "config server 'server'\n\toption wgrest_address 'vpn.example.net'\n";
    to.files
        .insert(BundleFile::UciWgrest, Secret::new(settings.to_owned()));
    loaded = store.save(&loaded, &to).unwrap();
    loaded = changed(&mut store, &loaded, network(EngineKind::Wireguard)).unwrap();
    loaded = changed(&mut store, &loaded, device("Blue laptop", FIRST)).unwrap();
    loaded = changed(&mut store, &loaded, network(EngineKind::Fvpnq)).unwrap();
    let mut to = loaded.raw.clone();
    let exit = "[ForestVPN]\n# Location = smart\n".to_owned();
    to.files
        .insert("exits/forestvpn.conf".parse().unwrap(), Secret::new(exit));
    loaded = store.save(&loaded, &to).unwrap();
    uci_says_the_same(&loaded);
    println!("revision {:?}", loaded.revision);
}

/// What an edit of LuCI's kind changes: seen by the stamp, and read.
#[test]
#[ignore = "needs an OpenWrt router: tests/lab/openwrt/run.sh"]
fn lab_sees_an_edit_of_somebody_else() {
    let mut store = UciStore::default();
    store.load().unwrap();
    let stamp = store.stamp().unwrap();
    sh("uci set network.wgrest_wg0.mtu=1380 && uci commit network");
    assert_ne!(store.stamp().unwrap(), stamp);
    let loaded = store.load().unwrap();
    assert_eq!(loaded.broken, []);
    assert_eq!(loaded.state.networks[0].mtu, Some(1380));
    uci_says_the_same(&loaded);
}

/// An edit that LuCI has not saved stays its own.
#[test]
#[ignore = "needs an OpenWrt router: tests/lab/openwrt/run.sh"]
fn lab_leaves_an_unsaved_edit_alone() {
    sh("uci set network.lan.wgrest_unsaved=1");
    let mut store = UciStore::default();
    let loaded = store.load().unwrap();
    changed(&mut store, &loaded, device("Green phone", SECOND)).unwrap();
    assert!(!sh("cat /etc/config/network").contains("wgrest_unsaved"));
    assert!(sh("uci changes network").contains("wgrest_unsaved"));
    sh("uci revert network");
}

/// The script has started LuCI's undo clock.
#[test]
#[ignore = "needs an OpenWrt router: tests/lab/openwrt/run.sh"]
fn lab_is_refused_while_luci_can_undo() {
    let mut store = UciStore::default();
    let loaded = store.load().unwrap();
    let before = sh("cat /etc/config/network /etc/config/firewall /etc/config/wgrest");
    let result = changed(&mut store, &loaded, device("Red tablet", THIRD));
    assert_eq!(result.err(), Some(StoreError::Pending));
    let after = sh("cat /etc/config/network /etc/config/firewall /etc/config/wgrest");
    assert_eq!(before, after);
}

/// What was saved is all there.
#[test]
#[ignore = "needs an OpenWrt router: tests/lab/openwrt/run.sh"]
fn lab_reads_what_was_saved() {
    let loaded = UciStore::default().load().unwrap();
    assert_eq!(loaded.broken, []);
    let networks = &loaded.state.networks;
    assert_eq!(networks.len(), 2);
    assert_eq!(networks[0].devices.len(), 2);
    assert_eq!(networks[1].engine, EngineKind::Fvpnq);
    assert_eq!(loaded.state.exits.len(), 1);
    uci_says_the_same(&loaded);
    println!("revision {:?}", loaded.revision);
}

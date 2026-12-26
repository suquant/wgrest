//! The contract of `tests/contract/`, kept by the real keeper over parts in memory.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;
use wgrest_core::model::{HostFile, Secret};
use wgrest_core::wire::ForestVpnCtx;
use wgrest_doubles::{contract, lock};
use wgrest_host::keeper::Keeper;

use support::{files, folder, parts, stranger, world};

/// The codes of RFC 6238 for the secret of the list: the present step, then the next, each
/// twice, since a step with a token is refused before its code is looked at.
fn codes() -> impl FnMut() -> String {
    let step = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30;
    let mut given = 0;
    move || {
        let step = step + given / 2 % 2;
        given += 1;
        let key = ring::hmac::Key::new(
            ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            b"Hello!\xde\xad\xbe\xef",
        );
        let tag = ring::hmac::sign(&key, &step.to_be_bytes());
        let tag = tag.as_ref();
        let at = usize::from(tag[tag.len() - 1] & 0x0f);
        let four: [u8; 4] = tag[at..at + 4].try_into().unwrap();
        format!(
            "{:06}",
            (u32::from_be_bytes(four) & 0x7fff_ffff) % 1_000_000
        )
    }
}

/// The steps that were asked for.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// A keeper for the machine of a scenario, as a line in and a line out.
fn start(machine: &[&str]) -> impl FnMut(&str) -> String {
    let has = |flag: &str| machine.contains(&flag);
    let world = world(&files(has("preset")));
    *lock(&world.forestvpn) = ForestVpnCtx {
        apps_possible: has("apps_possible"),
        openwrt: has("openwrt"),
        engine: has("engine"),
        linked: has("linked"),
        free: has("free"),
    };
    *lock(&world.host) = HostFile {
        exits_and_engines_off: has("host_off"),
        ..HostFile::default()
    };
    // The server has been running: its interfaces stand, so an edit is shown, not taken.
    Keeper::start(parts(&world, &folder(), 60))
        .unwrap()
        .apply_all();
    {
        let mut disk = lock(&world.disk);
        let store = &mut disk.as_mut().unwrap().store;
        store.found = vec![("wg1".parse().unwrap(), Some(stranger()))];
        if has("changed") {
            let wg0 = "wireguard/wg0.conf".parse().unwrap();
            let text = store.files.files[&wg0]
                .expose()
                .replace("Blue laptop", "Red laptop");
            store
                .found
                .push(("wg0".parse().unwrap(), Some(Secret::new(text))));
        }
    }
    let confirm = machine
        .iter()
        .find_map(|m| m.strip_prefix("confirm_seconds="))
        .map_or(60, |s| s.parse().unwrap());
    let mut keeper = Keeper::start(parts(&world, &folder(), confirm)).unwrap();
    assert_eq!(keeper.apply_all(), []);
    move |line: &str| {
        ASKED.fetch_add(1, Ordering::Relaxed);
        if line.is_empty() {
            return serde_json::to_string(&keeper.next_line()).unwrap();
        }
        let message = serde_json::from_str(line).unwrap();
        serde_json::to_string(&keeper.answer(message)).unwrap()
    }
}

#[test]
fn the_keeper_keeps_the_contract() {
    contract(start, false, codes());
    let cases: Value =
        serde_json::from_str(include_str!("../../../tests/contract/cases.json")).unwrap();
    let steps = cases.as_array().unwrap().iter();
    let all: usize = steps.map(|s| s["steps"].as_array().unwrap().len()).sum();
    // None was left out because an earlier answer gave nothing to name.
    assert_eq!(ASKED.load(Ordering::Relaxed), all);
}

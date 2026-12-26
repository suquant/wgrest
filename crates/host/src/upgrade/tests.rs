use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

use super::*;

static FOLDERS: AtomicUsize = AtomicUsize::new(0);

/// What the keeper behind the socket is like.
#[derive(Clone)]
struct Keeper {
    version: &'static str,
    faults: Vec<Value>,
    /// Bytes per second of Rosa's phone, down and up.
    rates: (u64, u64),
    /// How many asks it answers before it ends.
    lives: usize,
}

fn fine(version: &'static str) -> Keeper {
    Keeper {
        version,
        faults: Vec::new(),
        rates: (100, 100),
        lives: usize::MAX,
    }
}

/// The files of an upgrade in a folder of this test's own, and a keeper on its socket.
fn server(keeper: Keeper) -> Paths {
    let n = FOLDERS.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("wgrest-upgrade-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("prev")).unwrap();
    let paths = Paths {
        socket: dir.join("keeper.sock"),
        installed: dir.join("wgrest"),
        previous: dir.join("prev/wgrest"),
        record: dir.join("upgrade.json"),
    };
    std::fs::write(&paths.installed, "new").unwrap();
    std::fs::write(&paths.previous, "old").unwrap();
    let listener = UnixListener::bind(&paths.socket).unwrap();
    let keeper = Arc::new(keeper);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten().take(keeper.lives) {
            let mut lines = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            lines.read_line(&mut line).unwrap();
            let message: Value = serde_json::from_str(&line).unwrap();
            let reply = if message["do"] == "hello" {
                json!({"hello": {"version": keeper.version, "build": "x", "max_line": 1,
                    "certificate": "own"}})
            } else {
                let device = json!({"state": "online", "down": keeper.rates.0,
                    "up": keeper.rates.1, "day": 0, "quantum": false});
                json!({"doc": {"live": {"revision": "0000000000000000", "at": 1,
                    "faults": keeper.faults, "devices": {"k7m2q9x4": device}, "exits": {},
                    "apps": null, "forestvpn": null, "arrived": {}, "confirm": null,
                    "changed": [], "old_address": [], "check": null, "job": null,
                    "pair": null, "upgrade": null}}})
            };
            let mut stream = stream;
            writeln!(stream, "{}", json!({"id": 1, "reply": reply})).unwrap();
        }
    });
    paths
}

fn was() -> Before {
    before(&server(fine("3.0.0")).socket).unwrap()
}

fn watched(keeper: Keeper) -> (Paths, bool, usize) {
    let paths = server(keeper);
    let restarts = AtomicUsize::new(0);
    let restart = || {
        restarts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    };
    let kept = watch_for(
        &paths,
        &was(),
        "3.0.1",
        Duration::from_millis(400),
        &restart,
    );
    (paths, kept.is_ok(), restarts.load(Ordering::Relaxed))
}

fn record(paths: &Paths) -> Value {
    serde_json::from_slice(&std::fs::read(&paths.record).unwrap()).unwrap()
}

#[test]
fn a_build_that_works_is_kept_and_the_old_one_goes() {
    let (paths, kept, restarts) = watched(fine("3.0.1"));
    assert!(kept);
    assert_eq!(restarts, 0);
    assert!(!paths.previous.exists());
    assert_eq!(std::fs::read_to_string(&paths.installed).unwrap(), "new");
    assert_eq!(record(&paths)["kept"], true);
    assert_eq!(record(&paths)["from"], "3.0.0");
}

#[test]
fn a_build_that_does_not_is_taken_back() {
    let fault = json!({"step": "guard", "code": "not_applied", "since": 1});
    let broken = [
        // The old keeper still answers.
        fine("3.0.0"),
        Keeper {
            faults: vec![fault],
            ..fine("3.0.1")
        },
        // A device that was moving bytes sends and gets none.
        Keeper {
            rates: (100, 0),
            ..fine("3.0.1")
        },
        // It says once that all is well, then it is gone.
        Keeper {
            lives: 2,
            ..fine("3.0.1")
        },
    ];
    for keeper in broken {
        let (paths, kept, restarts) = watched(keeper);
        assert!(!kept);
        assert_eq!(restarts, 1);
        assert_eq!(std::fs::read_to_string(&paths.installed).unwrap(), "old");
        assert!(!paths.previous.exists());
        assert_eq!(record(&paths)["kept"], false);
    }
}

#[test]
fn no_keeper_at_all_is_taken_back_too() {
    let paths = server(fine("3.0.1"));
    std::fs::remove_file(&paths.socket).unwrap();
    let restart = || Ok(());
    let kept = watch_for(
        &paths,
        &was(),
        "3.0.1",
        Duration::from_millis(100),
        &restart,
    );
    // The sentence names the step.
    assert!(kept.unwrap_err().values.contains_key("step"));
    assert_eq!(std::fs::read_to_string(&paths.installed).unwrap(), "old");
}

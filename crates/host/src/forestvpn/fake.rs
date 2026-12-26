//! A socket that answers like `fv`, for the tests: one line in, what the script says out.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the script does with a request.
pub(super) enum Answer {
    Line(String),
    Silence,
    Endless,
}

pub(super) struct Fake {
    pub path: PathBuf,
    /// Every line that was asked, in order.
    pub asked: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

/// A folder of its own for each test.
pub(super) fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wgrest-fv-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(super) fn serve(path: &Path, script: impl Fn(&str) -> Answer + Send + 'static) -> Fake {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut line = String::new();
            if BufReader::new(&stream).read_line(&mut line).is_err() {
                continue;
            }
            let line = line.trim_end().to_owned();
            seen.lock().unwrap().push(line.clone());
            match script(&line) {
                Answer::Line(reply) => {
                    let _ = writeln!(stream, "{}", reply.trim_end());
                    // Until the other side has gone: macOS sets no time limit on a socket whose
                    // peer has closed it.
                    let _ = stream.read(&mut [0]);
                }
                Answer::Silence => std::thread::sleep(Duration::from_secs(20)),
                Answer::Endless => while stream.write_all(&[b'a'; 65536]).is_ok() {},
            }
        }
    });
    Fake {
        path: path.to_owned(),
        asked,
    }
}

/// The word of `"cmd"`.
pub(super) fn cmd(line: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
    value["cmd"].as_str().unwrap_or_default().to_owned()
}

//! Fetches ForestVPN's engine into `incoming/`, after a click. Nothing is trusted here: the keeper
//! checks the list, its signature and the archive before it installs anything.
#![cfg(feature = "tls")]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use wgrest_core::code::Code;
use wgrest_core::wire::{
    engine_machine, Job, JobKind, ENGINE_ARCHIVE, ENGINE_LIST, ENGINE_SIGNATURE,
};

use crate::acme::report;
use crate::fetch;
use crate::routes::exits::{store, INCOMING, UPLOAD_TIME};
use crate::server::App;

/// Where ForestVPN's files are, and its copies of them for a network that blocks the first. Set
/// here and nowhere else. Which one answers does not matter: the keeper checks the signature.
const FROM: [&str; 3] = [
    "https://downloads.fvpn.net",
    "https://s3.eu-central-1.amazonaws.com/fvpn-downloads",
    "https://github.com/forestvpn/downloads/releases/download/fvpn-downloads",
];

#[derive(Deserialize)]
struct List {
    packages: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Formats {
    tar: Option<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    current: Build,
}

#[derive(Debug, PartialEq, Deserialize)]
struct Build {
    path: String,
    size: u64,
}

/// The archive that the list names for a machine. It lies beside the list, wherever a list that
/// nobody has checked yet would like to send us.
fn archive(list: &[u8], machine: &str) -> Result<Build, Code> {
    let list: List = serde_json::from_slice(list).map_err(|_| Code::DownloadMismatch)?;
    let row = list.packages.get(machine).ok_or(Code::EngineUnavailable)?;
    // No other row is read: one in a form that came later would take the list from every machine.
    let row = Formats::deserialize(row).map_err(|_| Code::DownloadMismatch)?;
    let build = row.tar.ok_or(Code::EngineUnavailable)?.current;
    let plain = |c: char| c.is_ascii_alphanumeric() || "/-_.".contains(c);
    let beside = build.path.starts_with("fv-files/") && !build.path.contains("..");
    if beside && build.path.chars().all(plain) {
        Ok(build)
    } else {
        Err(Code::DownloadMismatch)
    }
}

/// One file of the release, streamed to the disk.
async fn file(from: &str, path: &str, name: &str) -> Result<(), Code> {
    let url = format!("{from}/{path}");
    let opened = tokio::time::timeout(Duration::from_secs(10), fetch::open(&url)).await;
    let Ok(Ok(answer)) = opened else {
        return Err(Code::DownloadFailed);
    };
    let to = Path::new(INCOMING).join(name);
    let kept = store(answer.into_body(), &to, UPLOAD_TIME).await;
    kept.map_err(|code| match code {
        Code::DiskFull => code,
        Code::TooLarge => Code::DownloadMismatch,
        _ => Code::DownloadFailed,
    })
}

/// The three files, all from the first place that gives them.
pub(crate) async fn fetch(app: &Arc<App>) -> Result<(), Code> {
    for from in FROM {
        let done = release(app, from).await;
        // What is wrong with a file is said; only one that does not come is worth another place.
        if done != Err(Code::DownloadFailed) {
            return done;
        }
    }
    Err(Code::DownloadFailed)
}

/// The three files from one place; how far the large one is goes to the page meanwhile.
async fn release(app: &Arc<App>, from: &str) -> Result<(), Code> {
    file(from, "fv-files/latest/release.json", ENGINE_LIST).await?;
    file(from, "fv-files/latest/release.json.sig", ENGINE_SIGNATURE).await?;
    let incoming = Path::new(INCOMING);
    let list = std::fs::read(incoming.join(ENGINE_LIST)).map_err(|_| Code::DiskFull)?;
    let build = archive(&list, engine_machine())?;
    let part = incoming.join(ENGINE_ARCHIVE).with_extension("part");
    let mut coming = std::pin::pin!(file(from, &build.path, ENGINE_ARCHIVE));
    let job = |kind, done| {
        Some(Job {
            kind,
            done,
            total: build.size,
            failed: None,
        })
    };
    loop {
        if let Ok(done) = tokio::time::timeout(Duration::from_millis(500), &mut coming).await {
            done?;
            // The keeper's part, which comes now.
            report(app, job(JobKind::Install, build.size)).await;
            return Ok(());
        }
        let so_far = std::fs::metadata(&part).map_or(0, |m| m.len());
        report(app, job(JobKind::Download, so_far)).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn list(path: &str) -> String {
        format!(
            r#"{{"seq":1,"packages":{{"x86_64":{{"tar":{{"current":{{"version":"1.2","files":{{}},"path":"{path}","size":7}}}}}},"mips":{{}}}}}}"#
        )
    }

    #[test]
    fn a_list_names_an_archive_beside_it_and_nothing_else() {
        let good = "fv-files/1.2/fv-1.2-linux-x86_64.tar.gz";
        let build = archive(list(good).as_bytes(), "x86_64").unwrap();
        assert_eq!((build.path.as_str(), build.size), (good, 7));
        for machine in ["mips", "armv7", ""] {
            let none = archive(list(good).as_bytes(), machine);
            assert_eq!(none, Err(Code::EngineUnavailable), "{machine}");
        }
        for path in [
            "fv-files/../ops/key",
            "ops/key",
            "@example.org/fv-files/a",
            "https://example.org/a",
            "fv-files/a?b",
            "fv-files/a b",
        ] {
            let other = archive(list(path).as_bytes(), "x86_64");
            assert_eq!(other, Err(Code::DownloadMismatch), "{path}");
        }
        assert_eq!(archive(b"<html>", "x86_64"), Err(Code::DownloadMismatch));
    }

    #[test]
    fn an_entry_of_another_machine_in_a_form_we_do_not_know_does_no_harm() {
        let good = "fv-files/1.2/fv-1.2-linux-x86_64.tar.gz";
        for strange in ["null", r#""a.pkg""#, r#"{"tar":{}}"#] {
            let list = list(good).replace(r#""mips":{}"#, &format!(r#""mips":{strange}"#));
            assert_eq!(archive(list.as_bytes(), "x86_64").unwrap().path, good);
            assert_eq!(
                archive(list.as_bytes(), "mips"),
                Err(Code::DownloadMismatch)
            );
        }
    }
}

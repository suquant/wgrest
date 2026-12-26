//! The parts list, CycloneDX 1.5: the crates of the binary and the packages of the page. It holds
//! no time and no random number, so it is the same for every build of a commit.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Map, Value};

use super::build::{self, run};
use super::{read, text};

/// `(name, version)` to SHA-256, as `Cargo.lock` has it for what came from the registry.
fn checksums(lock: &str) -> BTreeMap<(&str, &str), &str> {
    let mut sums = BTreeMap::new();
    for block in lock.split("[[package]]") {
        let field = |key: &str| {
            block.lines().find_map(|l| {
                l.strip_prefix(key)?
                    .strip_prefix(" = \"")?
                    .strip_suffix('"')
            })
        };
        if let (Some(name), Some(version), Some(sum)) =
            (field("name"), field("version"), field("checksum"))
        {
            sums.insert((name, version), sum);
        }
    }
    sums
}

fn str_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// The crates that `wgrest` links or builds with on the targets of a release, as `cargo tree`
/// prints them: `name vVersion (note)|licence`.
fn crates(tree: &str, lock: &str) -> Vec<Value> {
    let sums = checksums(lock);
    let mut parts = BTreeMap::new();
    for line in tree.lines() {
        let Some((package, licence)) = line.split_once('|') else {
            continue;
        };
        let mut words = package.split(' ');
        let name = words.next().unwrap_or_default();
        let version = words.next().unwrap_or_default().trim_start_matches('v');
        let mut part = Map::new();
        part.insert("type".into(), "library".into());
        part.insert("name".into(), name.into());
        part.insert("version".into(), version.into());
        part.insert("purl".into(), format!("pkg:cargo/{name}@{version}").into());
        part.insert("licenses".into(), json!([{ "expression": licence }]));
        if let Some(sum) = sums.get(&(name, version)) {
            part.insert(
                "hashes".into(),
                json!([{ "alg": "SHA-256", "content": sum }]),
            );
        }
        parts.insert((name, version), Value::Object(part));
    }
    parts.into_values().collect()
}

/// What the page is built from, without the tools that build it.
fn packages(lock: &Value) -> Vec<Value> {
    let mut parts = BTreeMap::new();
    let all = lock.get("packages").and_then(Value::as_object);
    for (path, package) in all.into_iter().flatten() {
        let Some((_, name)) = path.rsplit_once("node_modules/") else {
            continue;
        };
        let tool = ["dev", "optional", "devOptional"]
            .iter()
            .any(|key| package.get(*key).and_then(Value::as_bool) == Some(true));
        if tool {
            continue;
        }
        let version = str_of(package, "version");
        let purl = format!("pkg:npm/{}@{version}", name.replace('@', "%40"));
        parts.insert(
            purl.clone(),
            json!({ "type": "library", "name": name, "version": version, "purl": purl }),
        );
    }
    parts.into_values().collect()
}

pub fn make(root: &Path) -> Result<String, String> {
    let mut cargo = Command::new("cargo");
    cargo.current_dir(root).args([
        "tree",
        "--locked",
        "-p",
        "wgrest",
        "-e",
        "normal,build",
        "--prefix",
        "none",
    ]);
    cargo.args(["--no-dedupe", "--format", "{p}|{l}"]);
    for target in build::LINUX.iter().chain(&build::OPENWRT) {
        cargo.args(["--target", target.triple]);
    }
    let tree = String::from_utf8(run(&mut cargo)?).map_err(|e| e.to_string())?;
    let npm: Value = serde_json::from_slice(&read(&root.join("ui/package-lock.json"))?)
        .map_err(|e| format!("ui/package-lock.json: {e}"))?;
    let mut parts = crates(&tree, &text(&root.join("Cargo.lock"))?);
    parts.extend(packages(&npm));
    let list = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": { "component": {
            "type": "application", "name": "wgrest", "version": env!("CARGO_PKG_VERSION"),
        }},
        "components": parts,
    });
    serde_json::to_string_pretty(&list).map_err(|e| e.to_string())
}

//! One list of messages with the answers expected, for `fake-keeper` and the real keeper.

// This runs in tests only.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use serde_json::{json, Value};

const CASES: &str = include_str!("../../contract/cases.json");

/// Whether `got` has everything `want` names; `"$any"` stands for whatever is there.
fn has(got: &Value, want: &Value) -> bool {
    match (got, want) {
        (Value::Object(got), Value::Object(want)) => want
            .iter()
            .all(|(k, v)| got.get(k).is_some_and(|g| has(g, v))),
        _ => got == want || want == "$any",
    }
}

/// Puts what an earlier reply gave in the place of `"$name"`; false if none did.
fn fill(value: &mut Value, seen: &BTreeMap<&str, Value>) -> bool {
    match value {
        Value::String(text) => match text.strip_prefix('$') {
            Some(name) if name != "any" => match seen.get(name) {
                Some(known) => {
                    *value = known.clone();
                    true
                }
                None => false,
            },
            _ => true,
        },
        Value::Array(items) => items.iter_mut().all(|v| fill(v, seen)),
        Value::Object(map) => map.values_mut().all(|v| fill(v, seen)),
        _ => true,
    }
}

/// Where the values that later steps name stand in a reply.
const KEPT: [(&str, &str); 11] = [
    ("session", "/session/session"),
    ("cookie", "/session/cookie"),
    ("link", "/written/device/link"),
    ("link", "/written/admin/link"),
    ("link", "/choose"),
    ("watch", "/link_used/watch"),
    ("confirm", "/written/confirm/id"),
    ("seen", "/doc/file/seen"),
    ("network", "/written/network/name"),
    ("exit", "/written/exit/exit/id"),
    ("backup", "/backup"),
];

/// Runs every scenario of `tests/contract/cases.json`. `start` gives a keeper for a machine, as a
/// line in and a line out; an empty line in asks for the next line it sends by itself. With
/// `may_wait` a step marked `later` may still be answered `not_ready`, and a step that needs what
/// such a step would have given is left out. `code` gives a two-step code for the secret in the
/// list that was not given before: a keeper takes each only once.
///
/// The steps come from outside the VPN, or from the device at the step's `ip`. A keeper starts
/// with the networks, devices, admin, token and found files of `state.json` and the double.
pub fn contract<K: FnMut(&str) -> String>(
    start: impl Fn(&[&str]) -> K,
    may_wait: bool,
    mut code: impl FnMut() -> String,
) {
    let scenarios: Vec<Value> =
        serde_json::from_str(&CASES.replace("<this version>", env!("CARGO_PKG_VERSION"))).unwrap();
    for scenario in &scenarios {
        let machine: Vec<&str> = scenario["machine"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        let mut ask = start(&machine);
        let mut seen: BTreeMap<&str, Value> = BTreeMap::new();
        for (id, step) in (1u64..).zip(scenario["steps"].as_array().unwrap()) {
            let mut step = step.clone();
            if step.to_string().contains("\"$code\"") {
                seen.insert("code", json!(code()));
            }
            let push = step["push"] == true;
            let known = fill(&mut step, &seen) && (!push || seen.contains_key("watching"));
            if !known {
                assert!(
                    may_wait,
                    "{}: {}: nothing to name",
                    scenario["name"], step["say"]
                );
                continue;
            }
            // As web sends it: the keeper refuses a message without `via` on web's socket.
            let connection = step.get("connection").cloned().unwrap_or(json!(1));
            let ip = step.get("ip").cloned().unwrap_or(json!("203.0.113.9"));
            let https = step["https"] == true;
            let via = json!({"ip": ip, "https": https, "connection": connection});
            let mut message = json!({"id": id, "via": via, "do": step["do"]});
            if let Some(auth) = step.get("auth") {
                message["auth"] = auth.clone();
            }
            let sent = if push {
                String::new()
            } else {
                message.to_string()
            };
            let line: Value = serde_json::from_str(&ask(&sent)).unwrap();
            let said = format!("{}: {}: {line}", scenario["name"], step["say"]);
            let id = if push {
                seen["watching"].clone()
            } else {
                json!(id)
            };
            assert_eq!(line["id"], id, "{said}");
            let mut got = line["reply"].clone();
            if may_wait && step["later"] == true && got["error"]["code"] == "not_ready" {
                continue;
            }
            // "done" is a bare word.
            if got == "done" {
                got = json!({"done": null});
            }
            let mut want = step["reply"].clone();
            if want
                .as_object_mut()
                .unwrap()
                .remove("same_revision")
                .is_some()
            {
                assert_eq!(
                    Some(&got["written"]["revision"]),
                    seen.get("revision"),
                    "{said}"
                );
            }
            if let Some(new) = got["written"].get("revision") {
                seen.insert("revision", new.clone());
            }
            for (name, at) in KEPT {
                if let Some(value) = got.pointer(at).filter(|v| !v.is_null()) {
                    seen.insert(name, value.clone());
                }
            }
            if step["do"].get("watch").is_some() && got.get("doc").is_some() {
                seen.insert("watching", id);
            }
            assert!(has(&got, &want), "{said}\nexpected {want}");
        }
    }
}

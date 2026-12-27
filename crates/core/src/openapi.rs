//! `api/openapi.json`, made from the types. Test code only: no release carries it.
//!
//! `WGREST_UPDATE=1 cargo test -p wgrest-core --features openapi openapi` writes the file;
//! without the variable the test fails if the file is not what the types say.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::{json, Map, Value};
use utoipa::ToSchema;

use crate::model::{
    DeviceEdit, ExitEdit, NetworkEdit, NewAdmin, NewDevice, NewFileExit, NewForestVpnExit,
    NewNetwork, NewToken, Secret, SettingsEdit,
};
use crate::wire::*;

type Components = Map<String, Value>;
type Schema = fn(&mut Components) -> Value;

/// A reference to a type's schema, which is put into the components with all it refers to.
fn of<T: ToSchema>(components: &mut Components) -> Value {
    let name = T::name().into_owned();
    let mut all = vec![(name.clone(), T::schema())];
    T::schemas(&mut all);
    for (name, schema) in all {
        components.insert(name, serde_json::to_value(schema).unwrap());
    }
    json!({"$ref": format!("#/components/schemas/{name}")})
}

fn list<T: ToSchema>(components: &mut Components) -> Value {
    json!({"type": "array", "items": of::<T>(components)})
}

fn text(_: &mut Components) -> Value {
    json!({"type": "string"})
}

fn account(_: &mut Components) -> Value {
    json!({"type": "object", "required": ["account"], "properties": {"account": {"type": "string"}}})
}

fn spend(_: &mut Components) -> Value {
    json!({"type": "object", "properties": {"spend_connection": {"type": "boolean"}}})
}

fn certificate_for(_: &mut Components) -> Value {
    json!({"type": "object", "properties": {"name": {"type": "string"}, "address": {"type": "string"}}})
}

fn upload(_: &mut Components) -> Value {
    json!({"type": "string", "format": "binary"})
}

struct Route {
    method: &'static str,
    path: &'static str,
    body: Option<Schema>,
    answer: Option<Schema>,
    /// The route's own codes, beside those every route can answer.
    codes: &'static str,
}

fn route(
    method: &'static str,
    path: &'static str,
    body: Option<Schema>,
    answer: Option<Schema>,
    codes: &'static str,
) -> Route {
    Route {
        method,
        path,
        body,
        answer,
        codes,
    }
}

const DEVICE: &str =
    "name_empty name_taken address_taken address_invalid address_needed no_network \
    range_full range_clash date_past dns_invalid key_invalid changed_on_disk";
const NETWORK: &str = "port_invalid port_taken name_in_use range_invalid range_full range_clash \
    engine_missing engine_unavailable";
const EXIT_FILE: &str = "exit_file_invalid exit_file_hooks turned_off_by_host";
const FORESTVPN: &str =
    "engine_missing free_connection_cost free_refused free_used_up package_owns_routing";
const DOWNLOAD: &str = "download_mismatch download_failed download_unlicensed \
    engine_unavailable turned_off_by_host";
const APPS: &str = "engine_missing link_needed free_connection_cost engine_unavailable \
    package_owns_routing turned_off_by_host";

#[rustfmt::skip]
fn routes() -> Vec<Route> {
    let written: Option<Schema> = Some(of::<Written>);
    let session: Option<Schema> = Some(of::<SessionDoc>);
    vec![
        route("get", "/healthz", None, None, "keeper_away"),
        route("get", "/metrics", None, Some(text), ""),
        route("post", "/api/v1/login", Some(of::<Login>), Some(of::<LoginDoc>), "login_wrong code_needed code_wrong slow_down"),
        route("post", "/api/v1/logout", None, None, ""),
        route("post", "/api/v1/links/open", Some(of::<LinkCode>), Some(of::<LinkInfo>), "link_gone"),
        route("post", "/api/v1/links/use", Some(of::<LinkUse>), Some(of::<LinkUsed>), "link_gone key_invalid"),
        route("post", "/api/v1/links/watch", Some(of::<LinkWatch>), Some(of::<LinkState>), "link_gone"),
        route("post", "/api/v1/links/welcome", Some(of::<Welcome>), session, "link_gone password_short code_wrong"),
        route("get", "/api/v1/state", None, Some(of::<StateDoc>), ""),
        route("get", "/api/v1/live", None, Some(of::<Live>), ""),
        route("get", "/api/v1/events", None, Some(of::<Live>), ""),
        route("get", "/api/v1/log", None, Some(list::<LogEntry>), ""),
        route("post", "/api/v1/confirm", Some(of::<ConfirmAsk>), written, "confirm_gone confirm_elsewhere"),
        route("post", "/api/v1/devices", Some(of::<NewDevice>), written, DEVICE),
        route("patch", "/api/v1/devices/{id}", Some(of::<DeviceEdit>), written, DEVICE),
        route("delete", "/api/v1/devices/{id}", None, written, "date_past"),
        route("get", "/api/v1/devices/{id}/traffic", None, Some(list::<Hour>), ""),
        route("get", "/api/v1/devices/{id}/file", None, Some(of::<DeviceFile>), ""),
        route("post", "/api/v1/devices/{id}/pause", None, written, "date_past"),
        route("post", "/api/v1/devices/{id}/resume", None, written, "date_past"),
        route("post", "/api/v1/devices/{id}/replace", Some(of::<crate::model::KeyFields>), written, "link_gone key_invalid"),
        route("post", "/api/v1/devices/{id}/link", None, written, "link_gone"),
        route("delete", "/api/v1/devices/{id}/link", None, written, "link_gone"),
        route("post", "/api/v1/people/{name}/pause", None, written, ""),
        route("post", "/api/v1/people/{name}/resume", None, written, ""),
        route("delete", "/api/v1/people/{name}", None, written, ""),
        route("post", "/api/v1/networks", Some(of::<NewNetwork>), written, NETWORK),
        route("patch", "/api/v1/networks/{name}", Some(of::<NetworkEdit>), written, NETWORK),
        route("delete", "/api/v1/networks/{name}", None, written, ""),
        route("post", "/api/v1/networks/{name}/stop", None, written, "changed_on_disk"),
        route("post", "/api/v1/networks/{name}/start", None, written, "changed_on_disk"),
        route("get", "/api/v1/networks/{name}/file", None, Some(text), "changed_on_disk"),
        route("get", "/api/v1/files", None, Some(list::<FoundDoc>), ""),
        route("get", "/api/v1/files/{name}", None, Some(of::<FoundDoc>), "file_invalid port_missing save_config"),
        route("post", "/api/v1/files/{name}/adopt", Some(of::<AdoptBody>), written, "changed_meanwhile file_invalid port_missing save_config"),
        route("post", "/api/v1/files/{name}/apply", Some(of::<SeenBody>), written, "changed_meanwhile file_invalid port_missing save_config"),
        route("post", "/api/v1/files/{name}/undo", Some(of::<SeenBody>), written, "changed_meanwhile file_invalid port_missing save_config"),
        route("post", "/api/v1/exits", Some(of::<NewFileExit>), written, EXIT_FILE),
        route("patch", "/api/v1/exits/{id}", Some(of::<ExitEdit>), written, EXIT_FILE),
        route("delete", "/api/v1/exits/{id}", None, written, "turned_off_by_host"),
        route("post", "/api/v1/exits/forestvpn", Some(of::<NewForestVpnExit>), written, FORESTVPN),
        route("patch", "/api/v1/exits/forestvpn", Some(of::<ExitEdit>), written, FORESTVPN),
        route("delete", "/api/v1/exits/forestvpn", None, written, FORESTVPN),
        route("get", "/api/v1/exits/forestvpn/locations", None, Some(list::<LocationDoc>), "engine_missing"),
        route("post", "/api/v1/exits/forestvpn/pair", None, Some(of::<Pair>), "pairing_https"),
        route("delete", "/api/v1/exits/forestvpn/pair", None, None, ""),
        route("post", "/api/v1/exits/forestvpn/link", Some(account), written, "account_full pairing_https"),
        route("delete", "/api/v1/exits/forestvpn/link", None, written, ""),
        route("post", "/api/v1/exits/forestvpn/apps", Some(spend), written, APPS),
        route("delete", "/api/v1/exits/forestvpn/apps", None, written, ""),
        route("get", "/api/v1/engine", None, Some(of::<EngineDoc>), ""),
        route("delete", "/api/v1/engine", None, None, DOWNLOAD),
        route("post", "/api/v1/engine/install", None, None, DOWNLOAD),
        route("put", "/api/v1/engine/file", Some(upload), None, DOWNLOAD),
        route("get", "/api/v1/check", None, Some(of::<Check>), ""),
        route("post", "/api/v1/check", Some(of::<CheckAsk>), Some(of::<Check>), "busy not_applied"),
        route("post", "/api/v1/check/fix", Some(of::<FixAsk>), written, "busy not_applied"),
        route("get", "/api/v1/check/report", None, Some(text), ""),
        route("patch", "/api/v1/settings", Some(of::<SettingsEdit>), written, "vpn_only_refused dns_invalid port_taken"),
        route("post", "/api/v1/certificate", Some(certificate_for), written, "certificate_name certificate_port certificate_limit"),
        route("put", "/api/v1/password", Some(of::<NewPassword>), None, "login_wrong password_short"),
        route("put", "/api/v1/two-step", Some(of::<TwoStepOn>), None, "code_wrong"),
        route("delete", "/api/v1/two-step", Some(of::<TwoStepOff>), None, "code_wrong"),
        route("post", "/api/v1/admins", Some(of::<NewAdmin>), written, "name_taken"),
        route("delete", "/api/v1/admins/{name}", None, written, "last_admin"),
        route("post", "/api/v1/tokens", Some(of::<NewToken>), written, "name_taken"),
        route("delete", "/api/v1/tokens/{name}", None, written, ""),
        route("post", "/api/v1/backup", Some(of::<BackupAsk>), Some(of::<Secret>), "password_short needs_https"),
        route("post", "/api/v1/restore", Some(of::<RestoreAsk>), written, "backup_passphrase backup_damaged backup_newer needs_https"),
    ]
}

/// The routes anybody may call.
fn public(path: &str) -> bool {
    path == "/healthz" || path == "/api/v1/login" || path.starts_with("/api/v1/links/")
}

fn content(kind: &str, schema: Value) -> Value {
    json!({"content": {kind: {"schema": schema}}})
}

const JSON: &str = "application/json";

/// What a route's good answer is, where it is not JSON. Each `data:` line of a stream is one
/// document of the schema.
fn answer_kind(path: &str) -> &'static str {
    match path {
        "/api/v1/events" => "text/event-stream",
        "/metrics" | "/api/v1/check/report" | "/api/v1/networks/{name}/file" => "text/plain",
        _ => JSON,
    }
}

fn document() -> Value {
    let mut components = Components::new();
    let problem = of::<Problem>(&mut components);
    let mut paths = Map::new();
    for route in routes() {
        let mut answers = Map::new();
        let ok = match route.answer {
            Some(schema) => {
                let mut ok = content(answer_kind(route.path), schema(&mut components));
                ok["description"] = json!("Done.");
                ("200", ok)
            }
            None => ("204", json!({"description": "Done."})),
        };
        answers.insert(ok.0.to_owned(), ok.1);
        let mut refused = content(JSON, problem.clone());
        refused["description"] = json!("Not done; `code` says why.");
        answers.insert("default".to_owned(), refused);
        let mut operation = json!({"responses": answers});
        let codes: Vec<&str> = route.codes.split_whitespace().collect();
        if !codes.is_empty() {
            operation["x-codes"] = json!(codes);
        }
        if let Some(schema) = route.body {
            let kind = if route.path == "/api/v1/engine/file" {
                "application/octet-stream"
            } else {
                JSON
            };
            operation["requestBody"] = content(kind, schema(&mut components));
        }
        if public(route.path) {
            operation["security"] = json!([]);
        }
        let mut parameters: Vec<Value> = route
            .path
            .split('/')
            .filter_map(|part| part.strip_prefix('{')?.strip_suffix('}'))
            .map(|name| json!({"name": name, "in": "path", "required": true, "schema": {"type": "string"}}))
            .collect();
        if route.path.ends_with("/devices/{id}/file") {
            let kind = of::<ClientKind>(&mut components);
            parameters.push(json!({"name": "for", "in": "query", "schema": kind}));
        }
        if route.path.ends_with("/engine/file") {
            let name = of::<EngineFile>(&mut components);
            parameters
                .push(json!({"name": "name", "in": "query", "required": true, "schema": name}));
        }
        if !parameters.is_empty() {
            operation["parameters"] = json!(parameters);
        }
        paths.entry(route.path).or_insert_with(|| json!({}))[route.method] = operation;
    }
    json!({
        "openapi": "3.1.0",
        "info": {"title": "wgrest", "version": env!("CARGO_PKG_VERSION"), "license": {"name": "Apache-2.0"}},
        "security": [{"bearer": []}],
        "paths": paths,
        "components": {
            "schemas": components,
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        },
    })
}

/// Every `$ref` names a schema that is there.
fn refs<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                match value.as_str() {
                    Some(name) if key == "$ref" => out.push(name),
                    _ => refs(value, out),
                }
            }
        }
        Value::Array(list) => list.iter().for_each(|v| refs(v, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests;

#[test]
fn openapi_is_what_the_types_say() {
    let document = document();
    let mut named = Vec::new();
    refs(&document, &mut named);
    for name in named {
        let pointer = name.trim_start_matches('#');
        assert!(document.pointer(pointer).is_some(), "{name} is not there");
    }
    for route in routes() {
        for code in route.codes.split_whitespace() {
            assert!(
                crate::code::Code::ALL.iter().any(|c| c.as_str() == code),
                "{code}"
            );
        }
    }
    let text = serde_json::to_string_pretty(&document).unwrap() + "\n";
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/../../api/openapi.json");
    if std::env::var_os("WGREST_UPDATE").is_some() {
        std::fs::write(file, &text).unwrap();
    }
    let committed = std::fs::read_to_string(file).unwrap_or_default();
    assert!(
        text == committed,
        "api/openapi.json is old: see the head of openapi.rs"
    );
}

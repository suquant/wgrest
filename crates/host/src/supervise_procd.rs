//! procd on OpenWrt. An engine is registered through `ubus`, as an init script would do it, with
//! no file of its own: procd restarts it only if the definition changed, and never gives it up.
//! After a reboot the keeper registers it again, once its engine file is written.

use std::thread;
use std::time::Duration;

use serde_json::{json, Value as Json};
use wgrest_core::code::{Code, Value, Values};
use wgrest_core::wire::{Fault, Kind, Step};

use crate::seams::{Supervisor, Unit, UnitName};
use crate::sys::{self, Pass};

/// Units of procd.
#[derive(Debug)]
pub struct Procd {
    ubus: String,
}

impl Default for Procd {
    fn default() -> Self {
        Self {
            ubus: "ubus".to_owned(),
        }
    }
}

fn fault(code: Code, reason: &str) -> Fault {
    let mut values = Values::new();
    if !reason.is_empty() {
        values.insert("reason".to_owned(), Value::Text(reason.to_owned()));
    }
    Fault {
        step: Step::Link,
        network: None,
        code,
        values,
        kind: Kind::NotReady,
    }
}

/// The name of the service of procd.
fn service(name: &UnitName) -> String {
    match name {
        UnitName::Network(net) => format!("wgrest-fv-{net}"),
        UnitName::Exit => "wgrest-exit".to_owned(),
    }
}

impl Procd {
    /// One call to procd's `service` object; what it printed, or none if it refused.
    fn call(&self, method: &str, data: &Json) -> Result<Option<Vec<u8>>, Fault> {
        let data = data.to_string();
        let args = ["call", "service", method, &data];
        let out = sys::run(&mut Pass::default(), &self.ubus, &args, b"")
            .map_err(|_| fault(Code::NotApplied, "ubus"))?;
        Ok(out.status.success().then_some(out.stdout))
    }
}

impl Supervisor for Procd {
    fn ensure(&self, unit: &Unit) -> Result<(), Fault> {
        if unit.program.as_os_str().is_empty() {
            return Err(fault(Code::EngineMissing, ""));
        }
        let mut command = vec![unit.program.to_string_lossy().into_owned()];
        command.extend(unit.args.iter().cloned());
        let name = service(&unit.name);
        let data = json!({"name": name, "instances": {"instance1": {
            "command": command,
            // A run of an hour counts as sound; after 5 s it starts again, for ever.
            "respawn": ["3600", "5", "0"],
            "stdout": true,
            "stderr": true,
        }}});
        match self.call("set", &data)? {
            Some(_) => Ok(()),
            None => Err(fault(Code::NotApplied, &name)),
        }
    }

    fn stop(&self, name: UnitName) -> Result<(), Fault> {
        let service = service(&name);
        // Refused for a service that procd does not know, which is one that does not run.
        self.call("delete", &json!({"name": service}))?;
        // procd answers at once and ends the process behind it, killing it after 5 s.
        for _ in 0..70 {
            if self.instance(&name)? != Some(true) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(fault(Code::NotApplied, &service))
    }

    // Also one that waits for its next start: procd starts it again by itself.
    fn running(&self, name: UnitName) -> Result<bool, Fault> {
        Ok(self.instance(&name)?.is_some())
    }
}

impl Procd {
    /// Whether the process of the service runs; none for a service that procd does not have.
    fn instance(&self, name: &UnitName) -> Result<Option<bool>, Fault> {
        let service = service(name);
        let said = self.call("list", &json!({"name": service}))?;
        let said: Json = said
            .and_then(|text| serde_json::from_slice(&text).ok())
            .ok_or_else(|| fault(Code::NotApplied, &service))?;
        let instance = said.get(&service).and_then(|s| s.get("instances"));
        Ok(instance.and_then(|i| i.get("instance1")?.get("running")?.as_bool()))
    }
}

#[cfg(test)]
mod lab;
#[cfg(test)]
mod tests;

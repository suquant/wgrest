//! The programs of a router that read the same files: LuCI, netifd and fw4.

use std::fs;

use wgrest_core::code::Code;
use wgrest_core::model::{BundleFile, Secret};

use super::sections::zones;
use super::UciStore;
use crate::seams::{Loaded, Store};
use crate::sys::{self, Pass};

/// Not empty while LuCI waits for somebody to confirm an edit.
pub(super) const CLOCK: &str = "var/run/rpcd/snapshot-files";

impl UciStore {
    /// Whether LuCI's own undo clock runs: it would put whole files back over ours.
    pub(super) fn luci_waits(&self) -> bool {
        fs::read_dir(self.root.join(CLOCK)).is_ok_and(|mut entries| entries.next().is_some())
    }

    fn run(&self, program: &str, args: &[&str]) -> bool {
        sys::run(&mut Pass::default(), program, args, b"").is_ok_and(|out| out.status.success())
    }

    pub(super) fn firewall_accepts(&self) -> bool {
        self.run(&self.fw4, &["check"])
    }

    /// Tells netifd and fw4. What they make of it the routine reads from the machine.
    pub(super) fn reload(&self, network: bool, firewall: bool) {
        if network && !self.run(&self.ubus, &["call", "network", "reload"]) {
            eprintln!("reload network {}", Code::NotApplied);
        }
        if firewall && !self.run(&self.fw4, &["-q", "reload"]) {
            eprintln!("reload firewall {}", Code::NotApplied);
        }
    }

    /// LuCI gave a network another port, or made, switched off or removed one: its zone and port
    /// rule follow, once LuCI's own undo cannot take the edit back.
    pub(super) fn follow(&mut self, loaded: Loaded) -> Loaded {
        let new = zones(&loaded.state);
        if *self.zones.get_or_insert_with(|| new.clone()) == new || self.luci_waits() {
            return loaded;
        }
        let mut to = loaded.raw.clone();
        to.files.insert(BundleFile::UciFirewall, Secret::new(new));
        self.save(&loaded, &to).unwrap_or_else(|e| {
            eprintln!("zones {}", e.code());
            loaded
        })
    }
}

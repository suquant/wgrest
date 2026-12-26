//! The change log, what it tells about the clock, and what is kept in `/run` until a reboot.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use wgrest_core::model::{Change, DeviceId, IfName};
use wgrest_core::wire::{LogAction, LogEntry};

use super::Keeper;
use crate::log;

/// The release of this build, as the oldest time that can be true.
const RELEASED: u64 = 1_798_000_000;
/// How far beyond the newest known time an unsynchronised clock is believed.
const DRIFT: u64 = 30 * 24 * 3600;

/// The word of a change in the log, and what it was about.
pub(super) fn entry(what: &Change) -> Option<(LogAction, Option<&DeviceId>, Option<String>)> {
    use wgrest_core::model::Who;
    use Change as C;
    use LogAction as L;
    let of = |who: &Who| match who {
        Who::Device(_) => None,
        Who::Person(name) => Some(name.clone()),
    };
    fn id(who: &Who) -> Option<&DeviceId> {
        match who {
            Who::Device(id) => Some(id),
            Who::Person(_) => None,
        }
    }
    let network = |name: &IfName| Some(name.to_string());
    Some(match what {
        C::AddDevice(new) => (L::DeviceAdded, None, Some(new.name.to_string())),
        C::EditDevice { id, .. } => (L::DeviceEdited, Some(id), None),
        C::Pause(who) => (L::DevicePaused, id(who), of(who)),
        C::Resume(who) => (L::DeviceResumed, id(who), of(who)),
        C::Remove(who) => (L::DeviceRemoved, id(who), of(who)),
        C::Replace { id, .. } => (L::DeviceReplaced, Some(id), None),
        C::UseLink { .. } => (L::LinkUsed, None, None),
        C::NewLink(id) | C::CancelLink(id) => (L::LinkChanged, Some(id), None),
        C::End(ids) => (L::DeviceEnded, ids.first(), None),
        C::AddNetwork(_) => (L::NetworkChanged, None, None),
        C::EditNetwork { name, .. } => (L::NetworkChanged, None, network(name)),
        C::RemoveNetwork(name) | C::Stop(name) | C::Start(name) => {
            (L::NetworkChanged, None, network(name))
        }
        C::Adopt { file, .. } | C::Apply { file, .. } | C::Undo { file, .. } => {
            (L::FileDecided, None, network(file))
        }
        C::AddExit(_) | C::EditExit { .. } | C::RemoveExit(_) => (L::ExitChanged, None, None),
        C::ForestVpnApps { .. } | C::EditSettings { .. } => (L::SettingsChanged, None, None),
        C::SetPassword { admin, .. } | C::SetTwoStep { admin, .. } => {
            (L::LoginChanged, None, Some(admin.clone()))
        }
        C::Welcome { name, .. } => (L::LoginChanged, None, Some(name.to_string())),
        C::PresetAdmin { name, .. } => (L::AdminChanged, None, Some(name.to_string())),
        C::AddAdmin(new) => (L::AdminChanged, None, Some(new.name.to_string())),
        C::RemoveAdmin(name) => (L::AdminChanged, None, Some(name.clone())),
        C::AdminLink { admin, .. } => (
            L::LoginChanged,
            None,
            admin.as_ref().map(ToString::to_string),
        ),
        C::AddToken(new) => (L::TokenChanged, None, Some(new.name.to_string())),
        C::RemoveToken(name) => (L::TokenChanged, None, Some(name.clone())),
        C::Restore { .. } => (L::Restored, None, None),
        C::EngineSeq(_) => (L::EngineChanged, None, None),
        C::NewAddressSeen(_) => return None,
    })
}

impl Keeper {
    pub(super) fn clock_ok(&self) -> bool {
        let wall = self.now().wall;
        self.parts.machine.clock_synchronised()
            || (self.newest..=self.newest.saturating_add(DRIFT)).contains(&wall)
    }

    /// The newest time that is surely past: this build, and from there the lines of the log, as
    /// far as each is one that the clock is believed for. A line from a wrong clock leads nowhere.
    pub(super) fn newest_known(&self) -> u64 {
        let logged = log::read(&self.parts.log).unwrap_or_default();
        let times = logged.iter().rev().map(|entry| entry.at);
        times.fold(RELEASED, |newest, at| {
            if (newest..=newest.saturating_add(DRIFT)).contains(&at) {
                at
            } else {
                newest
            }
        })
    }

    /// Writes a file of root's alone in the folder that a reboot empties, whole or not at all.
    /// One that says so already is left as it is.
    pub(super) fn keep_in_run(&self, name: &str, bytes: &[u8]) -> bool {
        let path = self.parts.run.join(name);
        if std::fs::read(&path).is_ok_and(|was| was == bytes) {
            return true;
        }
        let next = path.with_extension("next");
        let _ = std::fs::remove_file(&next);
        let folder = path.parent().unwrap_or(&self.parts.run);
        let written = std::fs::create_dir_all(folder)
            .and_then(|()| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&next)
            })
            .and_then(|mut file| file.write_all(bytes))
            .and_then(|()| std::fs::rename(&next, &path));
        let written = written.map_err(|e| super::said(name, e));
        written.is_ok()
    }

    pub(super) fn note(
        &mut self,
        by: &str,
        action: LogAction,
        device: Option<&DeviceId>,
        subject: Option<String>,
    ) {
        let entry = LogEntry {
            at: self.now().wall,
            admin: by.to_owned(),
            action,
            device: device.cloned(),
            subject,
        };
        if self.clock_ok() {
            self.newest = self.newest.max(entry.at);
        }
        // The change is made; a log that cannot be written does not undo it.
        if let Err(e) = log::add(&self.parts.log, &entry) {
            eprintln!("log: {}", e.code);
        }
    }
}

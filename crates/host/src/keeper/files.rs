//! A file that somebody else wrote: it is found, shown with what differs, and then applied,
//! undone or adopted. Until then the network runs as it was last accepted.

use std::time::Duration;

use wgrest_core::change::difference;
use wgrest_core::code::Code;
use wgrest_core::conf;
use wgrest_core::model::Change;
use wgrest_core::model::{
    Admission, BrokenFile, Bundle, BundleFile, FoundFile, Hash, IfName, Network, Secret,
};
use wgrest_core::wire::{
    AdoptAsk, ChangedFile, Edit, FileSeen, FoundDoc, Problem, Written, WrittenObject,
};

use super::change::How;
use super::docs::network_doc;
use super::Keeper;
use crate::auth;
use crate::seams::StoreError;

/// The text without the letters of a key of WireGuard at its end, behind which comes the `=`.
fn keyless(text: &str) -> &str {
    let base64 = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/');
    let short = text.trim_end_matches(base64);
    if text.len() - short.len() < 43 {
        text
    } else {
        short
    }
}

/// A line with every key in it hidden, whatever it is called.
fn without_keys(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some((part, behind)) = rest.split_once('=') {
        let short = keyless(part);
        out += short;
        out += if short == part { "=" } else { "(hidden)" };
        rest = behind;
    }
    out + rest
}

/// How often the files are looked at.
const LOOK: Duration = Duration::from_secs(5);

/// A network's file that is not as it was last accepted, or is not ours.
pub(super) struct Found {
    pub net: IfName,
    /// None where the file was deleted.
    pub text: Option<Secret>,
    /// Unix time it was first seen like this.
    at: u64,
}

#[derive(Default)]
pub(super) struct Files {
    pub found: Vec<Found>,
    /// Names whose file makes this server a client of another one. They are not offered, and
    /// no network takes them.
    pub clients: Vec<IfName>,
    /// Time since boot of the next look, and of the next try of a save or of what the keeper
    /// writes by itself.
    next: Duration,
    pub retry: Duration,
    pub end_retry: Duration,
    /// Why the files could not be read the last time.
    error: Option<StoreError>,
}

/// The commands of a file as they are shown. A key may stand in one.
fn commands(text: Option<&Secret>) -> Vec<String> {
    let all = text.map(|t| conf::commands(t.expose())).unwrap_or_default();
    all.iter().map(|c| without_keys(c)).collect()
}

impl Files {
    pub fn get(&self, net: &IfName) -> Option<&Found> {
        self.found.iter().find(|f| &f.net == net)
    }

    /// Whether this network's file holds an edit.
    pub fn edited(&self, net: &IfName) -> bool {
        self.get(net).is_some()
    }
}

impl Keeper {
    /// Reads the state again if a file was touched, and what was found.
    pub(super) fn look_at_files(&mut self) {
        // Taken before the files are read: what is written meanwhile is seen the next time.
        let stamp = self.parts.store.stamp().ok();
        if stamp.is_some() && stamp != self.stamp {
            match self.parts.store.load() {
                Ok(loaded) => {
                    let changed = loaded.state != self.loaded.state;
                    self.loaded = loaded;
                    self.stamp = stamp;
                    self.files.error = None;
                    self.logins.keep(&self.loaded.state);
                    if changed && self.pending.is_none() {
                        self.want = self.with_held();
                        self.run_routine();
                    }
                }
                // Once, not at every look.
                Err(e) if self.files.error.as_ref() != Some(&e) => {
                    eprintln!("state: {} {e:?}", e.code());
                    self.files.error = Some(e);
                }
                Err(_) => {}
            }
        }
        self.look_at_found();
    }

    pub(super) fn look_at_files_in_time(&mut self) {
        if self.now().boot >= self.files.next {
            self.files.next = self.now().boot + LOOK;
            self.look_at_files();
        }
    }

    pub(super) fn look_at_found(&mut self) {
        let Ok(found) = self.parts.store.found() else {
            return;
        };
        let now = self.now().wall;
        let was = std::mem::take(&mut self.files.found);
        let (clients, offered): (Vec<_>, Vec<_>) = found.into_iter().partition(|(net, text)| {
            let client = text.as_ref().is_some_and(|t| conf::client(t.expose()));
            client && self.network(net).is_none()
        });
        self.files.clients = clients.into_iter().map(|(net, _)| net).collect();
        self.files.found = offered
            .into_iter()
            // What says the same as the accepted copy is no edit.
            .filter(|(net, text)| {
                let file = BundleFile::WireGuard(net.clone());
                text.is_none() || self.loaded.raw.files.get(&file) != text.as_ref()
            })
            .map(|(net, text)| {
                let same = was.iter().find(|f| f.net == net && f.text == text);
                let at = same.map_or(now, |f| f.at);
                Found { net, text, at }
            })
            .collect();
    }

    /// The ports of the files that were found.
    pub(super) fn found_ports(&self) -> Vec<u16> {
        let texts = self.files.found.iter().filter_map(|f| f.text.as_ref());
        texts.flat_map(|t| conf::ports(t.expose())).collect()
    }

    /// A network whose interface does not exist is made from its file as it is, as after a
    /// reboot; a file that cannot be read leaves the accepted copy.
    pub(super) fn take_new_files(&mut self) {
        let new: Vec<(IfName, Hash)> = self
            .files
            .found
            .iter()
            .filter_map(|found| {
                let net = self.network(&found.net)?;
                let text = found.text.as_ref()?;
                conf::network(&found.net, text.expose()).ok()?;
                let read = self.engine(net.engine).read(&found.net);
                matches!(read, Ok(None)).then(|| (found.net.clone(), auth::digest(text)))
            })
            .collect();
        for (file, seen) in new {
            let Some(found) = self.found_file(&file, seen) else {
                continue;
            };
            let what = Change::Apply { file, found, seen };
            if let Err(problem) = self.make(what, How::own()) {
                eprintln!("apply {}", problem.code);
            }
        }
    }

    pub(super) fn network(&self, name: &IfName) -> Option<&Network> {
        self.loaded.state.networks.iter().find(|n| &n.name == name)
    }

    /// The found file as a change takes it. A deleted one has no text to compare with what was
    /// shown, so what the admin sends counts.
    pub(super) fn found_file(&self, file: &IfName, seen: Hash) -> Option<FoundFile> {
        let found = self.files.get(file)?;
        let text = found.text.clone();
        let mut network = text
            .as_ref()
            .and_then(|t| conf::network(file, t.expose()).ok());
        if let Some(net) = &mut network {
            net.adopted = self
                .network(file)
                .map_or_else(|| self.parts.machine.started_by(file), |ours| ours.adopted);
        }
        Some(FoundFile {
            hash: text.as_ref().map_or(seen, auth::digest),
            commands: commands(text.as_ref()),
            network,
            text,
        })
    }

    /// What differs from what runs, and why the file cannot be read, if it cannot.
    fn compare(&self, found: &Found) -> (Vec<Edit>, Option<BrokenFile>) {
        let mut new = self.loaded.state.clone();
        let at = new.networks.iter().position(|n| n.name == found.net);
        let read = found
            .text
            .as_ref()
            .map(|t| conf::network(&found.net, t.expose()));
        match (read, at) {
            (Some(Err(broken)), _) => return (Vec::new(), Some(broken)),
            (Some(Ok(net)), Some(at)) => {
                if let Some(ours) = new.networks.get_mut(at) {
                    // What started the file is not an edit.
                    *ours = Network {
                        adopted: ours.adopted,
                        ..net
                    };
                }
            }
            (Some(Ok(net)), None) => new.networks.push(net),
            (None, Some(at)) => {
                new.networks.remove(at);
            }
            (None, None) => {}
        }
        (difference(&self.loaded.state, &new), None)
    }

    pub(super) fn found_doc(&self, found: &Found) -> FoundDoc {
        let network = found
            .text
            .as_ref()
            .and_then(|t| conf::network(&found.net, t.expose()).ok());
        // A device without a name is called by its id.
        let named = |d: &&wgrest_core::model::Device| d.name.as_str() != d.id.to_string();
        let devices = network.iter().flat_map(|n| &n.devices);
        let waits = |d: &&wgrest_core::model::Device| matches!(d.admission, Admission::Waiting(_));
        let (edits, broken) = self.compare(found);
        FoundDoc {
            file: found.net.clone(),
            ours: self.network(&found.net).is_some(),
            devices: devices
                .clone()
                .filter(named)
                .map(|d| d.name.to_string())
                .collect(),
            unnamed: devices.filter(|d| !named(d) && !waits(d)).count() as u32,
            commands: commands(found.text.as_ref()),
            edits,
            broken,
            seen: found.text.as_ref().map(auth::digest),
        }
    }

    pub(super) fn changed_files(&self) -> Vec<ChangedFile> {
        self.files
            .found
            .iter()
            .filter(|f| self.network(&f.net).is_some())
            .map(|f| {
                let (edits, broken) = self.compare(f);
                ChangedFile {
                    file: f.net.clone(),
                    at: f.at,
                    edits,
                    broken,
                }
            })
            .collect()
    }

    /// A file as it is shown: no private key, shared key or hash of a link in it.
    pub(super) fn hidden(bundle: &Bundle, net: &IfName) -> Option<String> {
        let text = bundle.files.get(&BundleFile::WireGuard(net.clone()))?;
        let mut shown = String::new();
        for line in text.expose().split_inclusive('\n') {
            let key = line.split_once('=').map_or("", |(key, _)| keyless(key));
            // As `wg` reads it: without case and spaces, also in a comment.
            let letters = key.chars().filter(|c| c.is_ascii_alphabetic());
            let word = letters.collect::<String>().to_ascii_lowercase();
            let secret = ["privatekey", "presharedkey", "setup"];
            if secret.iter().any(|s| word.contains(s)) {
                shown += key;
                shown += "= (hidden)\n";
                continue;
            }
            // A device's own public key is no secret; it ends at the second `=`.
            let own = line
                .match_indices('=')
                .nth(1)
                .filter(|_| word == "publickey");
            let (own, rest) = line.split_at(own.map_or(0, |(at, _)| at + 1));
            shown += own;
            shown += &without_keys(rest);
        }
        Some(shown)
    }

    pub(super) fn adopt(&mut self, ask: AdoptAsk, how: How) -> Result<Written, Problem> {
        self.look_at_files();
        let found = self.found_file(&ask.file, Hash([0; 32]));
        let found = found.ok_or(Code::NotFound)?;
        if self.network(&ask.file).is_some() {
            return Err(Code::NameInUse.into());
        }
        if found.commands != ask.seen_commands {
            return Err(Code::ChangedMeanwhile.into());
        }
        let what = Change::Adopt {
            file: ask.file.clone(),
            found,
        };
        self.decided(what, &ask.file, how)
    }

    /// Takes over an edit, or writes the accepted file back over it.
    pub(super) fn decide(
        &mut self,
        ask: FileSeen,
        apply: bool,
        how: How,
    ) -> Result<Written, Problem> {
        self.look_at_files();
        let found = self.found_file(&ask.file, ask.seen);
        // Only a network of ours is applied or undone; a stranger's file is adopted.
        let found = found.filter(|_| self.network(&ask.file).is_some());
        let found = found.ok_or(Code::NotFound)?;
        if found.text.is_some() && found.hash != ask.seen {
            return Err(Code::ChangedMeanwhile.into());
        }
        let file = ask.file.clone();
        let seen = ask.seen;
        let what = if apply {
            Change::Apply { file, found, seen }
        } else {
            Change::Undo { file, seen }
        };
        self.decided(what, &ask.file, how)
    }

    fn decided(&mut self, what: Change, file: &IfName, how: How) -> Result<Written, Problem> {
        let mut written = self.make(what, how)?.written;
        let facts = self.parts.machine.facts().unwrap_or_default();
        let net = self.want.networks.iter().find(|n| &n.name == file);
        written.object = net
            .and_then(|n| network_doc(n, &facts))
            .map(|doc| WrittenObject::Network(Box::new(doc)));
        Ok(written)
    }
}

//! A change from message to disk: check, apply, read back, save, answer. A change that can cut
//! off who asks is applied and not saved until it is kept.

use std::time::Duration;

use wgrest_core::change::{change, risk, write};
use wgrest_core::code::{Code, Value};
use wgrest_core::model::{
    Bundle, BundleFile, Change, Exit, Hash, IfName, Network, Refusal, Revision, State,
};
use wgrest_core::wire::{
    Confirm, Ctx, Facts, Fault, FaultDoc, ForestVpnCtx, Kind, Problem, WayIn, Written,
};

use super::journal::entry;
use super::{random, Keeper};
use crate::seams::{Loaded, StoreError};

/// The most bytes of all files together, which are in memory several times over at each change
/// and at each start. 10,000 devices take 2 MiB.
const FILES: usize = 8 << 20;

/// A change that runs and is not saved.
pub(super) struct Pending {
    pub id: u64,
    /// Time since boot at which it is undone.
    until: Duration,
    /// The same as the wall clock shows it.
    pub until_wall: u64,
    /// The web connection that made it; a confirm has to be newer.
    connection: Option<u64>,
    from: Loaded,
    to: Bundle,
    what: Change,
    by: String,
    pub state: State,
    /// On a router the change is written at once: what goes back if nobody keeps it.
    back: Option<Bundle>,
}

impl Pending {
    /// The files as they will be saved.
    pub fn files(&self) -> &Bundle {
        &self.to
    }
}

/// Who makes a change and how.
#[derive(Clone)]
pub(super) struct How {
    pub way: WayIn,
    /// What is stored of the one code or token that this change hands out.
    pub secret: Hash,
    /// No 60 s clock: the shell, a token that says so, or the keeper itself.
    pub confirm_now: bool,
    pub connection: Option<u64>,
    /// The name in the change log.
    pub by: String,
}

impl How {
    /// What the keeper does by itself.
    pub fn own() -> Self {
        Self {
            way: WayIn::Local,
            secret: Hash([0; 32]),
            confirm_now: true,
            connection: None,
            by: "wgrest".to_owned(),
        }
    }
}

/// What a change did.
pub(super) struct Made {
    pub old: State,
    pub written: Written,
    /// The exits as `change` made them: only here are the lines that are never written.
    pub exits: Vec<Exit>,
}

/// The changes that stay in effect on a full disk: a stolen phone must not wait for space.
fn holds(what: &Change) -> bool {
    matches!(what, Change::Pause(_) | Change::Remove(_) | Change::End(_))
}

/// The changes that take a login away, or open the way to one that does.
fn ends_login(what: &Change) -> bool {
    matches!(
        what,
        Change::RemoveAdmin(_)
            | Change::RemoveToken(_)
            | Change::SetPassword { .. }
            | Change::AdminLink { .. }
            | Change::Welcome { .. }
    )
}

fn size(bundle: &Bundle) -> usize {
    bundle.files.values().map(|text| text.expose().len()).sum()
}

pub(super) fn network<'a>(state: &'a State, name: &IfName) -> Option<&'a Network> {
    state.networks.iter().find(|n| &n.name == name)
}

/// The networks that differ.
fn touched(old: &State, new: &State) -> Vec<IfName> {
    let mut names: Vec<IfName> = old
        .networks
        .iter()
        .chain(&new.networks)
        .map(|n| n.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names.retain(|n| network(old, n) != network(new, n));
    names
}

fn saved_error(error: StoreError) -> Problem {
    let mut problem = Problem::from(error.code());
    if let StoreError::Io(errno) = error {
        let step = Value::Text("save".to_owned());
        problem.values.insert("step".to_owned(), step);
        let errno = Value::Number(errno.unsigned_abs().into());
        problem.values.insert("errno".to_owned(), errno);
    }
    problem
}

fn refused(fault: Fault) -> Problem {
    let mut values = fault.values;
    let step = serde_json::to_value(fault.step).unwrap_or_default();
    let step = step.as_str().unwrap_or_default().to_owned();
    values.insert("step".to_owned(), Value::Text(step));
    Problem {
        code: fault.code,
        field: None,
        values,
    }
}

impl Keeper {
    /// What the machine knows of ForestVPN, with what the engine said of the account.
    fn forestvpn_ctx(&self) -> ForestVpnCtx {
        let mut known = self.parts.machine.forestvpn();
        if let Some(account) = self.away.account {
            (known.linked, known.free) = (account.linked, account.free);
        }
        known
    }

    fn ctx(&self, how: &How) -> Result<Ctx, Problem> {
        let facts = self.parts.machine.facts();
        self.ctx_with(how, facts.map_err(|f| Problem::from(f.code))?)
    }

    pub(super) fn ctx_with(&self, how: &How, facts: Facts) -> Result<Ctx, Problem> {
        let mut files: Vec<IfName> = self
            .loaded
            .raw
            .files
            .keys()
            .filter_map(|f| match f {
                BundleFile::WireGuard(name) => Some(name.clone()),
                _ => None,
            })
            .collect();
        files.extend(self.files.found.iter().map(|f| f.net.clone()));
        files.extend(self.files.clients.iter().cloned());
        Ok(Ctx {
            now: self.now(),
            clock_ok: self.clock_ok(),
            host: self.parts.machine.host(),
            random: random()?,
            facts,
            way_in: how.way.clone(),
            forestvpn: self.forestvpn_ctx(),
            secret: how.secret,
            files,
            ports: self.found_ports(),
        })
    }

    /// Why a network that was asked for is not there, if its file cannot be read.
    fn broken(&self) -> Option<Problem> {
        let broken = self.loaded.broken.first()?;
        let mut problem = Problem::from(broken.code);
        let file = Value::Text(broken.file.clone());
        problem.values.insert("file".to_owned(), file);
        let line = Value::Number(broken.line.into());
        problem.values.insert("line".to_owned(), line);
        Some(problem)
    }

    /// The answer while another change waits to be kept.
    pub(super) fn one_at_a_time(&self) -> Result<(), Problem> {
        let Some(pending) = &self.pending else {
            return Ok(());
        };
        let mut problem = Problem::from(Code::ChangePending);
        let left = pending.until.saturating_sub(self.now().boot).as_secs();
        problem
            .values
            .insert("retry_in".to_owned(), Value::Number(left.max(1)));
        Err(problem)
    }

    /// The same, but a change that ends a login goes first: whoever has a stolen session or
    /// token could otherwise keep it for as long as he keeps a change waiting.
    pub(super) fn one_at_a_time_but(&mut self, ends_login: bool) -> Result<(), Problem> {
        if let Some(pending) = self.pending.as_mut().filter(|_| ends_login) {
            pending.until = Duration::ZERO;
            self.confirm_clock();
        }
        self.one_at_a_time()
    }

    /// The revision that readers are given. A change that waits counts as made, so that its
    /// undoing is a change too.
    pub(super) fn revision(&self) -> Revision {
        match &self.pending {
            Some(p) if p.back.is_none() => p.to.revision(),
            _ => self.loaded.revision,
        }
    }

    pub(super) fn written(&self, confirm: Option<Confirm>) -> Written {
        let faults = self.faults().into_iter().map(FaultDoc::from).collect();
        Written {
            revision: self.revision(),
            confirm,
            faults,
            object: None,
        }
    }

    /// The files as they are believed to be on the disk for this change: to apply, undo or
    /// adopt is to save from the text that was found.
    fn on_the_disk_for(&self, what: &Change) -> Loaded {
        let mut from = self.loaded.clone();
        if let Change::Adopt { file, .. } | Change::Apply { file, .. } | Change::Undo { file, .. } =
            what
        {
            if let Some(found) = self.files.found.iter().find(|f| &f.net == file) {
                let name = BundleFile::WireGuard(file.clone());
                match &found.text {
                    Some(text) => from.raw.files.insert(name, text.clone()),
                    None => from.raw.files.remove(&name),
                };
            }
        }
        from
    }

    /// Check, apply to the machine, read back, save: nothing is saved that the machine did not
    /// take.
    pub(super) fn make(&mut self, what: Change, how: How) -> Result<Made, Problem> {
        self.look_at_files();
        self.one_at_a_time_but(ends_login(&what))?;
        let old = self.want.clone();
        let ctx = self.ctx(&how)?;
        let new = change(&old, &what, &ctx).map_err(|refusal: Refusal| match self.broken() {
            Some(broken) if refusal.code == Code::NotFound => broken,
            _ => refusal.into(),
        })?;
        self.names_free(&old, &new, &ctx.facts)?;
        let exits = new.exits.clone();
        let changed = touched(&old, &new);
        let decides = matches!(
            what,
            Change::Adopt { .. } | Change::Apply { .. } | Change::Undo { .. }
        );
        // An edit that is not decided yet is never written over.
        if !decides && changed.iter().any(|n| self.files.edited(n)) {
            return Err(Code::ChangedOnDisk.into());
        }
        let from = self.on_the_disk_for(&what);
        let to = write(&self.loaded.raw, &self.loaded.state, &new, &what)?;
        let was = size(&self.loaded.raw);
        if !holds(&what) && size(&to) > was.max(FILES) {
            return Err(Code::TooLarge.into());
        }
        // A restore brings everything, and on OpenWrt the firewall follows the networks: two
        // states do not say what that does to who asks.
        let shape = |s: &State| {
            let of = |n: &Network| (n.name.clone(), n.port, n.stopped, n.lan);
            s.networks.iter().map(of).collect::<Vec<_>>()
        };
        let risky = !how.confirm_now
            && (risk(&old, &new, &how.way)
                || matches!(what, Change::Restore { .. })
                || (ctx.facts.openwrt && shape(&old) != shape(&new)));

        let faults = self.converge_to(&new);
        // What was refused before a pause is no reason to let the device in again.
        let refusal = faults.iter().find(|f| {
            let here = !holds(&what) && f.network.as_ref().is_some_and(|n| changed.contains(n));
            f.kind == Kind::Refused && (here || !self.routine.has(f))
        });
        if let Some(fault) = refusal.cloned() {
            let back = self.converge_to(&old);
            self.keep_faults(back);
            return Err(refused(fault));
        }
        self.keep_faults(faults);
        self.call_back_if_set_back(&old, &new);

        if risky {
            self.changes += 1;
            let now = self.now();
            let mut pending = Pending {
                id: self.changes,
                until: now.boot + self.parts.confirm,
                until_wall: now.wall + self.parts.confirm.as_secs(),
                connection: how.connection,
                from,
                to,
                what,
                by: how.by,
                state: new.clone(),
                back: None,
            };
            // The zone and the port rule are made from what is written, so a router writes at
            // once. The copy it holds is put back by the next start, if we do not.
            if ctx.facts.openwrt {
                if let Err(error) = self.save_held(&mut pending) {
                    let back = self.converge_to(&old);
                    self.keep_faults(back);
                    return Err(saved_error(error));
                }
            }
            let confirm = Confirm {
                id: pending.id,
                until: pending.until_wall,
            };
            self.pending = Some(pending);
            self.want = new;
            return Ok(Made {
                old,
                exits,
                written: self.written(Some(confirm)),
            });
        }
        if let Err(error) = self.save(&from, &to, &what, &how.by, new) {
            let back = self.converge_to(&old);
            self.keep_faults(back);
            return Err(saved_error(error));
        }
        Ok(Made {
            old,
            exits,
            written: self.written(None),
        })
    }

    fn save_held(&mut self, p: &mut Pending) -> Result<(), StoreError> {
        let old = self.loaded.clone();
        self.parts.store.hold(Some(&old))?;
        let saved = self.save(&p.from, &p.to, &p.what, &p.by, p.state.clone());
        match saved {
            Ok(()) => p.back = Some(old.raw),
            Err(_) => self.parts.store.hold(None)?,
        }
        saved
    }

    /// Saves a change that the machine has taken. A pause, an end or a removal stays in effect
    /// when the disk does not take it, and is saved later.
    fn save(
        &mut self,
        from: &Loaded,
        to: &Bundle,
        what: &Change,
        by: &str,
        new: State,
    ) -> Result<(), StoreError> {
        match self.parts.store.save(from, to) {
            Ok(loaded) => {
                self.loaded = loaded;
                self.stamp = None;
                self.held.clear();
                self.want = self.loaded.state.clone();
            }
            Err(e) if holds(what) && e != StoreError::ChangedOnDisk => {
                eprintln!("save {}", e.code());
                self.held.push(what.clone());
                self.want = new;
            }
            Err(e) => return Err(e),
        }
        self.keep_held();
        self.logins.keep(&self.loaded.state);
        self.save_sessions();
        if let Some((action, device, subject)) = entry(what) {
            self.note(by, action, device, subject);
        }
        self.look_at_found();
        Ok(())
    }

    /// Tries again to save what a full disk did not take.
    pub(super) fn retry_save(&mut self) {
        if self.held.is_empty() || self.pending.is_some() || self.now().boot < self.files.retry {
            return;
        }
        self.files.retry = self.now().boot + Duration::from_secs(5);
        let what = Change::End(Vec::new());
        let Ok(to) = write(&self.loaded.raw, &self.loaded.state, &self.want, &what) else {
            return;
        };
        if let Ok(loaded) = self.parts.store.save(&self.loaded, &to) {
            self.loaded = loaded;
            self.stamp = None;
            self.held.clear();
            self.keep_held();
            self.want = self.loaded.state.clone();
        }
    }

    /// Keeps the change that waits, if this is a newer connection than the one that made it.
    pub(super) fn confirm(&mut self, id: u64, connection: Option<u64>) -> Result<Written, Problem> {
        let newer = |made: Option<u64>| match (connection, made) {
            (Some(now), Some(then)) => now > then,
            _ => true,
        };
        let now = self.now().boot;
        let waits = |p: &mut Pending| p.id == id && newer(p.connection) && now < p.until;
        let Some(p) = self.pending.take_if(waits) else {
            return Err(Code::ConfirmGone.into());
        };
        let kept = match p.back {
            Some(_) => self.parts.store.hold(None),
            None => self.save(&p.from, &p.to, &p.what, &p.by, p.state.clone()),
        };
        if let Err(error) = kept {
            // It can be tried again until the clock undoes it.
            self.pending = Some(p);
            return Err(saved_error(error));
        }
        // An edit from outside was read while the change waited, and waited for this.
        let want = self.with_held();
        if want != self.want {
            self.want = want;
            self.run_routine();
        }
        Ok(self.written(None))
    }

    /// Undoes a change that nobody kept: the saved state is applied again.
    pub(super) fn confirm_clock(&mut self) {
        let now = self.now().boot;
        let Some(mut p) = self.pending.take_if(|p| now >= p.until) else {
            return;
        };
        if let Some(old) = &p.back {
            if let Err(error) = self.write_back(old) {
                // It is tried again; a restart puts the copy back too.
                eprintln!("undo {}", error.code());
                p.until = now + Duration::from_secs(5);
                self.pending = Some(p);
                return;
            }
        }
        self.want = self.with_held();
        self.run_routine();
        self.call_back_after_undo(&p.state);
    }

    fn write_back(&mut self, old: &Bundle) -> Result<(), StoreError> {
        self.loaded = self.parts.store.save(&self.loaded, old)?;
        self.stamp = None;
        self.logins.keep(&self.loaded.state);
        self.parts.store.hold(None)
    }

    /// Ends the devices whose date has passed, if the clock can be trusted.
    pub(super) fn end_devices(&mut self) {
        if self.pending.is_some() || !self.clock_ok() {
            return;
        }
        let wall = self.now().wall;
        let devices = self.want.networks.iter().flat_map(|n| &n.devices);
        let due: Vec<_> = devices
            .filter(|d| d.ends.is_some_and(|at| at <= wall))
            .filter(|d| matches!(d.admission, wgrest_core::model::Admission::Active(_)))
            .map(|d| d.id.clone())
            .collect();
        if due.is_empty() || self.now().boot < self.files.end_retry {
            return;
        }
        // One that cannot be written is not asked about again at once; the routine leaves it out.
        self.files.end_retry = self.now().boot + Duration::from_secs(30);
        if let Err(problem) = self.make(Change::End(due), How::own()) {
            eprintln!("end {}", problem.code);
            self.run_routine();
        }
    }
}

//! The check and its repairs, the report, the closed engine's file, and the faults that only
//! time brings.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::Duration;

use wgrest_core::check::exit_values;
use wgrest_core::code::{Code, Value};
use wgrest_core::model::{
    Certificate, Change, DeviceId, EngineKind, Etag, ExitRef, IfName, NetworkEdit, Refusal,
    SettingsEdit,
};
use wgrest_core::wire::{
    Answer, AppsState, Check, CheckName, CheckResult, CheckStep, ExitState, Fault, FixStep, Kind,
    LogAction, Problem, Standing, Step, Upgrade, Written,
};

use super::account::{Account, Then};
use super::change::How;
use super::exits::TRIAL;
use super::web::addresses;
use super::{Job, Keeper, To};
use crate::seams::UnitName;

/// How long the dashboard's port may be taken before that is a fault.
const DEAF: Duration = Duration::from_secs(10);
/// A third of the life of a certificate of Let's Encrypt: for a name, and for a bare address.
const NAME_THIRD: u64 = 30 * 24 * 3600;
const ADDRESS_THIRD: u64 = 53 * 3600;

/// The word of a serialised unit variant, as the API has it.
fn word(value: &impl serde::Serialize) -> String {
    let value = serde_json::to_value(value).unwrap_or_default();
    value.as_str().unwrap_or_default().to_owned()
}

impl Keeper {
    pub(super) fn start_check(&mut self, device: Option<DeviceId>) -> Result<Answer, Problem> {
        if self.check.as_ref().is_some_and(|c| c.running) {
            return Err(Code::Busy.into());
        }
        let check = Check {
            at: self.now().wall,
            running: true,
            passive: false,
            steps: Vec::new(),
        };
        self.check = Some(check.clone());
        // The same state as the plan has, or a device that left directly looks like a fault.
        let state = self.effective(&self.want.clone());
        let walk = self.parts.machine.check(state, device);
        let sender = self.sender.clone();
        self.spawn(move || {
            let mut progress = |steps| {
                // The keeper is gone only when the process ends.
                let _ = sender.send(super::Event::Done(Box::new(Job::Steps(steps))));
            };
            Job::Walked(walk(&mut progress))
        });
        Ok(Answer::Check(Box::new(check)))
    }

    /// The steps as far as the check knows them, with what only the keeper knows: ForestVPN's
    /// own words for why its exit does not answer, and where the apps' part stands.
    pub(super) fn checked_steps(&mut self, mut steps: Vec<CheckStep>) {
        let exits = self.live().exits;
        let apps = self.away.apps.clone();
        let stopped = self
            .faults()
            .iter()
            .find(|s| s.fault.code == Code::EngineStopped)
            .map_or(self.now().wall, |s| s.since);
        for step in &mut steps {
            if let CheckResult::Broken { code, values } = &mut step.result {
                if *code == Code::EngineStopped {
                    values.insert("since".to_owned(), Value::Number(stopped));
                }
                let via = match (step.step, step.exit) {
                    (CheckName::Exit, Some(ExitRef::Via(id))) => exits.get(&id).map(|e| (id, e)),
                    _ => None,
                };
                if let Some((id, found)) = via {
                    if matches!(found, ExitState::UsedUp { .. }) {
                        *code = Code::FreeUsedUp;
                    }
                    values.extend(exit_values(&self.want, id, found));
                }
            }
            if let (CheckName::Apps, Some(apps)) = (step.step, &apps) {
                if apps.state == AppsState::On {
                    step.result = CheckResult::Fine {
                        values: Default::default(),
                    };
                } else if let Some(code) = apps.reason {
                    // Amber at most: the other devices do not depend on it.
                    step.result = CheckResult::Warn {
                        code,
                        values: Default::default(),
                    };
                }
            }
        }
        if let Some(check) = &mut self.check {
            check.steps = steps;
        }
    }

    pub(super) fn walked(&mut self, done: Result<(), Fault>) {
        if let Err(fault) = done {
            eprintln!("check: {}", fault.code);
        }
        if let Some(check) = &mut self.check {
            check.running = false;
        }
    }

    /// The check and the faults as words and codes alone: no name, key or address.
    pub(super) fn report(&mut self) -> String {
        let mut out = format!("wgrest {}\n", env!("CARGO_PKG_VERSION"));
        let networks = &self.want.networks;
        let devices: usize = networks.iter().map(|n| n.devices.len()).sum();
        // Writing to a `String` cannot fail.
        let _ = writeln!(
            out,
            "networks: {}\ndevices: {devices}\nexits: {}",
            networks.len(),
            self.want.exits.len()
        );
        for standing in self.faults() {
            let fault = standing.fault;
            let _ = writeln!(out, "fault {}: {}", word(&fault.step), fault.code);
        }
        for step in self.check.iter().flat_map(|c| &c.steps) {
            let result = match &step.result {
                CheckResult::Running => "running".to_owned(),
                CheckResult::Fine { .. } => "fine".to_owned(),
                CheckResult::Broken { code, .. } => format!("broken {code}"),
                CheckResult::Warn { code, .. } => format!("warn {code}"),
                CheckResult::NotTested => "not tested".to_owned(),
                CheckResult::NotReached => "not reached".to_owned(),
            };
            let _ = writeln!(out, "{}: {result}", word(&step.step));
        }
        out
    }

    /// The size that the last check found to pass, if large packets got lost.
    fn lost_above(&self) -> Option<u16> {
        let steps = self.check.iter().flat_map(|c| &c.steps);
        let mut found = steps.filter_map(|s| match &s.result {
            CheckResult::Warn {
                code: Code::LargePacketsLost,
                values,
            } => match values.get("bytes") {
                Some(Value::Number(n)) => u16::try_from(*n).ok(),
                _ => None,
            },
            _ => None,
        });
        let first = found.next()?;
        Some(found.fold(first, u16::min))
    }

    /// One named repair, asked for by the admin.
    pub(super) fn fix(&mut self, step: FixStep, how: How) -> Result<Written, Problem> {
        self.one_at_a_time()?;
        match step {
            FixStep::Forwarding | FixStep::Nat => {
                self.parts.machine.fix(step).map_err(|f| f.code)?;
            }
            FixStep::Engine => {
                let fvpnq = self.want.networks.iter();
                let units = fvpnq
                    .filter(|n| n.engine == EngineKind::Fvpnq)
                    .map(|n| UnitName::Network(n.name.clone()))
                    .chain([UnitName::Exit])
                    .collect::<Vec<_>>();
                for unit in units {
                    if let Err(fault) = self.parts.supervisor.stop(unit) {
                        return Err(fault.code.into());
                    }
                }
            }
            FixStep::OtherFirewalls => {
                let edit = SettingsEdit {
                    other_firewalls: Some(wgrest_core::model::OtherFirewalls::Manage),
                    ..SettingsEdit::default()
                };
                let etag = Etag::Any;
                return Ok(self.make(Change::EditSettings { etag, edit }, how)?.written);
            }
            FixStep::Mtu => {
                let mtu = self.lost_above().ok_or(Code::NotFound)?;
                // ponytail: every network, not only the one whose way lost them: the step does
                // not name it, and one value that fits every exit is what a device file needs.
                let names: Vec<IfName> =
                    self.want.networks.iter().map(|n| n.name.clone()).collect();
                let mut written = None;
                for name in names {
                    let edit = NetworkEdit {
                        mtu: Some(Some(mtu)),
                        ..NetworkEdit::default()
                    };
                    let what = Change::EditNetwork {
                        name,
                        etag: Etag::Any,
                        edit,
                    };
                    written = Some(self.make(what, how.clone())?.written);
                }
                return Ok(written.ok_or(Code::NotFound)?);
            }
        }
        self.run_routine();
        Ok(self.written(None))
    }

    /// Installs what lies in `incoming/`, in a thread of its own.
    pub(super) fn install_engine(&mut self, to: To, how: How) -> Result<(), Problem> {
        if self.parts.machine.host().exits_and_engines_off {
            return Err(Code::TurnedOffByHost.into());
        }
        if self.installing {
            return Err(Code::Busy.into());
        }
        self.one_at_a_time()?;
        self.installing = true;
        let install = self
            .parts
            .machine
            .engine_install(self.want.server.engine_seq);
        self.spawn(move || Job::Installed(to, how, install()));
        Ok(())
    }

    pub(super) fn installed(&mut self, to: To, how: How, done: Result<u64, Refusal>) {
        self.installing = false;
        let result = done.map_err(Problem::from).and_then(|seq| {
            if let Err(problem) = self.make(Change::EngineSeq(seq), how) {
                // What is not written down is not used.
                let _ = self.parts.machine.engine_back();
                return Err(problem);
            }
            // The units move over to the new file.
            self.away.trial = Some(self.now().boot + TRIAL);
            self.run_routine();
            Ok(Answer::Done)
        });
        self.finish(to, result);
    }

    /// Signs out if an account is linked, and then removes the engine.
    pub(super) fn ask_remove_engine(
        &mut self,
        to: To,
        how: How,
    ) -> Result<Option<Answer>, Problem> {
        self.one_at_a_time()?;
        if self.away.account.is_some_and(|a| a.linked) || self.parts.machine.forestvpn().linked {
            self.sign_out(to, how, Then::Remove)?;
            return Ok(None);
        }
        self.remove_engine(how)?;
        Ok(Some(Answer::Done))
    }

    /// Takes along what cannot be without the engine, then the engine.
    pub(super) fn remove_engine(&mut self, how: How) -> Result<(), Problem> {
        self.turn_off_forestvpn(how.clone())?;
        let fvpnq: Vec<IfName> = self
            .want
            .networks
            .iter()
            .filter(|n| n.engine == EngineKind::Fvpnq)
            .map(|n| n.name.clone())
            .collect();
        for name in fvpnq {
            let edit = NetworkEdit {
                engine: Some(EngineKind::Wireguard),
                ..NetworkEdit::default()
            };
            let what = Change::EditNetwork {
                name,
                etag: Etag::Any,
                edit,
            };
            self.make(what, how.clone())?;
        }
        self.stop_exit_unit()?;
        self.parts.machine.engine_remove()?;
        self.away.trial = None;
        // The identity went with it, also when ForestVPN did not take the sign-out.
        self.away.status = None;
        self.remember(Some(Account {
            linked: false,
            free: true,
        }));
        self.note(&how.by, LogAction::EngineChanged, None, None);
        Ok(())
    }

    /// The faults of the routine and of everything beside it, as they stand.
    pub(super) fn faults(&self) -> Vec<Standing> {
        let mut all = self.routine.standing.clone();
        all.extend(self.faults_beside());
        all
    }

    /// What is wrong beside the routine: files, the clock, the certificate and the page's port.
    pub(super) fn faults_beside(&self) -> Vec<Standing> {
        let now = self.now();
        let mut all = Vec::new();
        let mut add = |step, code, values: &[(&str, Value)]| {
            let values = values.iter().map(|(n, v)| ((*n).to_owned(), v.clone()));
            let fault = Fault {
                step,
                network: None,
                code,
                values: values.collect(),
                kind: Kind::NotReady,
            };
            let known = self.beside.iter().find(|s| s.fault == fault);
            all.push(Standing {
                since: known.map_or(now.wall, |s| s.since),
                fault,
                retry_at: None,
            });
        };
        if !self.held.is_empty() {
            add(Step::Save, Code::DiskFull, &[]);
        }
        for broken in &self.loaded.broken {
            let file = Value::Text(broken.file.clone());
            let line = Value::Number(broken.line.into());
            add(Step::Save, broken.code, &[("file", file), ("line", line)]);
        }
        let mut devices = self.want.networks.iter().flat_map(|n| &n.devices);
        if !self.clock_ok() && devices.any(|d| d.ends.is_some()) {
            add(Step::Clock, Code::ClockUnsure, &[]);
        }
        if let Some((code, until)) = self.certificate_fault() {
            add(Step::Listen, code, &[("until", Value::Number(until))]);
        }
        // For a moment a port may still be held by the socket that is given up for it.
        for (address, (since, taken)) in &self.deaf {
            if *taken && now.boot.saturating_sub(*since) >= DEAF {
                let port = Value::Number(address.port().into());
                add(Step::Listen, Code::PagePortTaken, &[("port", port)]);
            }
        }
        // Nothing listens then, so only the shell and the log can say it.
        let listen = self.want.server.listen;
        if listen.is_ipv6()
            && !listen.ip().is_unspecified()
            && self.parts.machine.facts().is_ok_and(|f| f.no_ipv6)
            && addresses(&self.want.server, &[], false).contains(&listen)
        {
            let port = Value::Number(listen.port().into());
            add(Step::Listen, Code::PageNoIpv6, &[("port", port)]);
        }
        all.dedup_by(|a, b| a.fault == b.fault);
        all
    }

    /// Puts the certificate that ends soon among the faults.
    pub(super) fn certificate_fault(&self) -> Option<(Code, u64)> {
        let Certificate::LetsEncrypt(name) = &self.want.server.certificate else {
            return None;
        };
        let until = self.web_report.certificate.as_ref()?.until;
        let third = if name.as_str().parse::<IpAddr>().is_ok() {
            ADDRESS_THIRD
        } else {
            NAME_THIRD
        };
        (until.saturating_sub(self.now().wall) < third)
            .then_some((Code::CertificateExpiring, until))
    }

    /// What the last upgrade came to; `upgrade::watch` writes it.
    pub(super) fn upgraded(&self) -> Option<Upgrade> {
        let file = self.parts.log.with_file_name("upgrade.json");
        serde_json::from_slice(&std::fs::read(file).ok()?).ok()
    }
}

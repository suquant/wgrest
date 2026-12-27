//! The changes that bring whole files: a found one, an edited one, a backup.

use super::networks::insert_network;
use super::refuse;
use crate::code::{Code, Value};
use crate::conf::{self, Used};
use crate::model::{
    AdminLogin, Admission, Bundle, Certificate, FoundFile, Hash, IfName, Network, Refusal, Setup,
    StartedBy, State,
};
use crate::wire::Ctx;

type Done = Result<(), Refusal>;

/// The network of a found file, if it can be read and takes nobody's key or id.
fn usable<'a>(state: &State, file: &IfName, found: &'a FoundFile) -> Result<&'a Network, Refusal> {
    let unreadable = || {
        let broken = found
            .text
            .as_ref()
            .and_then(|text| conf::network(file, text.expose()).err());
        let code = broken.as_ref().map_or(Code::FileInvalid, |b| b.code);
        let line = broken.map_or(0, |b| b.line);
        let mut refusal = refuse(code, "file");
        let name = format!("{file}.conf");
        refusal.values.insert("file".to_owned(), Value::Text(name));
        refusal
            .values
            .insert("line".to_owned(), Value::Number(line.into()));
        refusal
    };
    let net = found
        .network
        .as_ref()
        .filter(|n| &n.name == file)
        .ok_or_else(unreadable)?;
    let mut used = Used::default();
    for other in state.networks.iter().filter(|n| &n.name != file) {
        let _ = used.take(other, &[]);
    }
    used.take(net, &[])
        .map_err(|_| refuse(Code::KeyInvalid, "file"))?;
    Ok(net)
}

pub(super) fn adopt(state: &mut State, file: &IfName, found: &FoundFile, ctx: &Ctx) -> Done {
    if state.networks.iter().any(|n| &n.name == file) {
        return Err(refuse(Code::NameInUse, "file"));
    }
    let net = usable(state, file, found)?.clone();
    insert_network(state, net, ctx);
    Ok(())
}

pub(super) fn apply(
    state: &mut State,
    file: &IfName,
    found: &FoundFile,
    seen: Hash,
    ctx: &Ctx,
) -> Done {
    if found.hash != seen {
        return Err(Code::ChangedMeanwhile.into());
    }
    let before = state.networks.iter().position(|n| &n.name == file);
    if found.text.is_none() {
        let before = before.ok_or(refuse(Code::NotFound, "file"))?;
        state.networks.remove(before);
        return Ok(());
    }
    let mut net = usable(state, file, found)?.clone();
    let ours = found.text.as_ref().is_some_and(|t| conf::ours(t.expose()));
    if let Some(before) = before {
        let old = state.networks.remove(before);
        if !ours {
            net.adopted = old.adopted;
        }
    }
    insert_network(state, net, ctx);
    Ok(())
}

/// What a backup says, as this machine takes it.
pub(super) fn restore(state: &State, bundle: &Bundle, ctx: &Ctx) -> Result<State, Refusal> {
    let (mut new, broken) = conf::state(bundle);
    let ours = bundle.files.iter().all(|(file, text)| {
        !matches!(file, crate::model::BundleFile::WireGuard(_)) || conf::ours(text.expose())
    });
    if !broken.is_empty() || !ours {
        return Err(Code::BackupDamaged.into());
    }
    for net in &mut new.networks {
        if ctx.facts.openwrt && !net.name.as_str().starts_with("wgrest_") {
            net.name = format!("wgrest_{}", net.name)
                .parse()
                .map_err(|_| Code::NameInUse)?;
        }
        // What started the file is a fact of this disk.
        let here = state.networks.iter().find(|n| n.name == net.name);
        net.adopted = here.map_or(StartedBy::Nothing, |n| n.adopted);
    }
    // A router has no TLS, and another machine gets no plain HTTP.
    if ctx.facts.openwrt && matches!(new.server.certificate, Certificate::Proxy { .. }) {
        new.server.certificate = Certificate::Own;
    }
    new.server.engine_seq = new.server.engine_seq.max(state.server.engine_seq);
    once(state, &mut new);
    Ok(new)
}

/// A link or a preset password that works once does not come back with a backup: only what is
/// still open on this server stays open.
fn once(here: &State, new: &mut State) {
    let mut open = Vec::new();
    for admin in &here.admins {
        match &admin.login {
            AdminLogin::Invited(setup) => open.push(setup.hash),
            AdminLogin::Active { reset, .. } => open.extend(reset.map(|s| s.hash)),
            AdminLogin::Preset { .. } => {}
        }
    }
    for device in here.networks.iter().flat_map(|n| &n.devices) {
        if let Admission::Waiting(Some(setup)) = device.admission {
            open.push(setup.hash);
        }
    }
    let used = |setup: &Setup| !open.contains(&setup.hash);
    for admin in &mut new.admins {
        let same = here.admins.iter().any(|a| a.login == admin.login);
        match &mut admin.login {
            AdminLogin::Invited(setup) if used(setup) => setup.until = 0,
            AdminLogin::Active { reset, .. } => *reset = reset.filter(|s| !used(s)),
            AdminLogin::Preset { until, .. } if !same => *until = 0,
            _ => {}
        }
    }
    for device in new.networks.iter_mut().flat_map(|n| &mut n.devices) {
        if let Admission::Waiting(setup) = &mut device.admission {
            *setup = setup.filter(|s| !used(s));
        }
    }
}

//! `Change` to a new state or a refusal ([`change`]), the same change to the files' lines
//! ([`write`]), and what a change means for whoever asked for it ([`risk`], [`difference`]).

use crate::code::{Code, Value, Values};
use crate::conf::MTU;
use crate::model::{Change, Name, Network, Refusal, State};
use crate::wire::{Ctx, Facts};

mod devices;
mod etag;
mod files;
mod networks;
mod server;
mod view;
mod writer;

pub use etag::{etag, Tagged};
pub use view::{difference, risk, route_allowed};
pub use writer::write;

fn refuse(code: Code, field: &'static str) -> Refusal {
    Refusal {
        code,
        field: Some(field),
        values: Values::new(),
    }
}

/// A refusal whose sentence shows one text.
fn refuse_with(code: Code, field: &'static str, name: &str, value: String) -> Refusal {
    let mut refusal = refuse(code, field);
    refusal.values.insert(name.to_owned(), Value::Text(value));
    refusal
}

/// A name as a file can say it: without the spaces around it.
fn trimmed(name: &Name) -> Name {
    let short = name.as_str().trim().parse();
    short.unwrap_or_else(|_| name.clone())
}

/// Every rule about input lives here.
pub fn change(state: &State, what: &Change, ctx: &Ctx) -> Result<State, Refusal> {
    let mut new = state.clone();
    match what {
        Change::AddDevice(device) => devices::add(&mut new, device, ctx)?,
        Change::EditDevice { id, etag, edit } => devices::edit(&mut new, id, *etag, edit, ctx)?,
        Change::Pause(who) => devices::pause(&mut new, who, ctx)?,
        Change::Resume(who) => devices::resume(&mut new, who, ctx)?,
        Change::Remove(who) => devices::remove(&mut new, who)?,
        Change::Replace { id, key } => devices::replace(&mut new, id, *key, ctx)?,
        Change::UseLink { code, key } => devices::use_link(&mut new, *code, *key, ctx)?,
        Change::NewLink(id) => devices::new_link(&mut new, id, ctx)?,
        Change::CancelLink(id) => devices::cancel_link(&mut new, id)?,
        Change::End(ids) => devices::end(&mut new, ids, ctx)?,
        Change::NewAddressSeen(ids) => devices::address_seen(&mut new, ids),
        Change::AddNetwork(network) => networks::add_network(&mut new, network, ctx)?,
        Change::EditNetwork { name, etag, edit } => {
            networks::edit_network(&mut new, name, *etag, edit, ctx)?;
            mark_moved(state, &mut new, ctx.now.wall);
        }
        Change::RemoveNetwork(name) => {
            networks::network(&mut new, name)?;
            new.networks.retain(|n| &n.name != name);
        }
        Change::Stop(name) => networks::network(&mut new, name)?.stopped = true,
        Change::Start(name) => networks::network(&mut new, name)?.stopped = false,
        Change::EditSettings { etag, edit } => {
            server::settings(&mut new, *etag, edit, ctx)?;
            mark_moved(state, &mut new, ctx.now.wall);
        }
        Change::AddExit(exit) => server::add_exit(&mut new, exit, ctx)?,
        Change::EditExit { id, etag, edit } => {
            server::edit_exit(&mut new, *id, *etag, edit, ctx)?;
        }
        Change::RemoveExit(id) => server::remove_exit(&mut new, *id)?,
        Change::ForestVpnApps {
            on,
            spend_connection,
        } => server::apps(&mut new, *on, *spend_connection, ctx)?,
        Change::SetPassword { admin, hash } => server::set_password(&mut new, admin, hash)?,
        Change::SetTwoStep { admin, set } => server::set_two_step(&mut new, admin, set)?,
        Change::AddAdmin(admin) => server::add_admin(&mut new, admin, ctx)?,
        Change::RemoveAdmin(name) => server::remove_admin(&mut new, name)?,
        Change::AddToken(token) => server::add_token(&mut new, token, ctx)?,
        Change::RemoveToken(name) => server::remove_token(&mut new, name)?,
        Change::AdminLink { admin, setup } => {
            server::admin_link(&mut new, admin.as_ref(), *setup)?;
        }
        Change::Welcome {
            code,
            name,
            password,
            two_step,
        } => server::welcome(&mut new, *code, name, password, two_step, ctx)?,
        Change::PresetAdmin {
            name,
            password,
            until,
        } => server::preset_admin(&mut new, name, password, *until),
        Change::EngineSeq(seq) => new.server.engine_seq = new.server.engine_seq.max(*seq),
        Change::Adopt { file, found } => files::adopt(&mut new, file, found, ctx)?,
        Change::Apply { file, found, seen } => {
            files::apply(&mut new, file, found, *seen, ctx)?;
        }
        // The files go back to what was accepted, which is what `state` says. That the admin
        // saw the text that is being written over, the keeper checks: it has the text.
        Change::Undo { .. } => {}
        Change::Restore { bundle, .. } => return files::restore(state, bundle, ctx),
    }
    Ok(new)
}

/// `host:port` as a device's file has it.
fn endpoint(state: &State, port: u16) -> Option<String> {
    let host = state.server.address.as_ref()?.as_str();
    Some(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// Marks the devices whose file has an address or port that is no longer the server's.
fn mark_moved(old: &State, new: &mut State, now: u64) {
    let now_at: Vec<_> = new.networks.iter().map(|n| endpoint(new, n.port)).collect();
    for (net, at) in new.networks.iter_mut().zip(now_at) {
        let before = old.networks.iter().find(|n| n.name == net.name);
        let was = before.and_then(|n| endpoint(old, n.port));
        let (Some(was), Some(at)) = (was, at) else {
            continue;
        };
        if was == at {
            continue;
        }
        for device in &mut net.devices {
            if crate::conf::render::device_key(device).is_none() {
                continue;
            }
            match &device.old_address {
                Some(old) if old.address == at => device.old_address = None,
                Some(_) => {}
                None => {
                    device.old_address = Some(crate::model::OldAddress {
                        address: was.clone(),
                        since: now,
                    });
                }
            }
        }
    }
}

/// The MTU of a network's interface and of its devices' files: what the file says, else what
/// fits the uplink, at most what also fits through a ForestVPN exit.
pub fn mtu(net: &Network, facts: &Facts) -> u16 {
    let uplink = facts
        .routes
        .iter()
        .filter(|r| r.table == 254 && r.dest.prefix() == 0)
        .min_by_key(|r| r.metric)
        .and_then(|r| facts.links.iter().find(|l| l.name == r.device));
    let fits = uplink.map_or(MTU, |link| {
        u16::try_from(link.mtu.saturating_sub(80))
            .unwrap_or(MTU)
            .clamp(1280, MTU)
    });
    net.mtu.unwrap_or(fits)
}

#[cfg(test)]
pub(crate) mod tests;

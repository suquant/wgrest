//! The changes of exits, settings, admins and tokens.

use super::devices::{dns_valid, exit_there, same, LINK_SECONDS};
use super::{etag, refuse, trimmed, Tagged};
use crate::code::Code;
use crate::model::{
    Admin, AdminLogin, Certificate, DeviceId, Etag, Exit, ExitEdit, ExitId, ExitNumber, ExitRef,
    Hash, Name, NewAdmin, NewExit, NewToken, PasswordHash, Reachable, Refusal, ServerDns,
    SettingsEdit, Setup, State, Token, TwoStep,
};
use crate::wire::{Ctx, WayIn};

type Done = Result<(), Refusal>;

pub(super) fn settings(state: &mut State, tag: Etag, edit: &SettingsEdit, ctx: &Ctx) -> Done {
    if matches!(tag, Etag::Is(seen) if seen != etag(Tagged::Server(&state.server))) {
        return Err(Code::ChangedMeanwhile.into());
    }
    if edit.reachable == Some(Reachable::Vpn) && matches!(ctx.way_in, WayIn::Address(_)) {
        return Err(refuse(Code::VpnOnlyRefused, "reachable"));
    }
    if edit.listen.is_some_and(|l| l.port() == 0) {
        return Err(refuse(Code::PortInvalid, "listen"));
    }
    if let Some(ServerDns::Address(a)) = edit.dns {
        dns_valid(a)?;
    }
    if let Some(exit) = edit.new_device_exit {
        exit_there(state, exit, "new_device_exit")?;
        // Free runs out every day, and then every new device would be without internet.
        if exit == ExitRef::Via(ExitId::ForestVpn) && ctx.forestvpn.free {
            return Err(refuse(Code::BadRequest, "new_device_exit"));
        }
    }
    if let Some(certificate) = &edit.certificate {
        // OpenWrt has no TLS, and another machine gets no plain HTTP.
        if matches!(certificate, Certificate::Proxy { .. }) && ctx.facts.openwrt {
            return Err(refuse(Code::BadRequest, "certificate"));
        }
        certificate.check().map_err(|c| refuse(c, "certificate"))?;
    }
    let server = &mut state.server;
    if let Some(address) = &edit.address {
        server.address = Some(address.clone());
    }
    server.listen = edit.listen.unwrap_or(server.listen);
    server.reachable = edit.reachable.unwrap_or(server.reachable);
    if let Some(certificate) = &edit.certificate {
        server.certificate = certificate.clone();
    }
    // Nobody outside can check a name for a page that only the VPN reaches.
    let checked = matches!(server.certificate, Certificate::LetsEncrypt(_));
    if server.reachable == Reachable::Vpn && checked {
        server.certificate = Certificate::Own;
    }
    server.dns = edit.dns.unwrap_or(server.dns);
    server.ipv6 = edit.ipv6.unwrap_or(server.ipv6);
    server.new_device_exit = edit.new_device_exit.unwrap_or(server.new_device_exit);
    server.other_firewalls = edit.other_firewalls.unwrap_or(server.other_firewalls);
    server.hide_forestvpn = edit.hide_forestvpn.unwrap_or(server.hide_forestvpn);
    server.security_notice = edit.security_notice.unwrap_or(server.security_notice);
    Ok(())
}

/// Puts exactly these devices on the exit; others that used it go to Direct.
fn assign(state: &mut State, exit: ExitId, devices: &[DeviceId]) -> Done {
    let via = ExitRef::Via(exit);
    let known = |id: &DeviceId| {
        state
            .networks
            .iter()
            .flat_map(|n| &n.devices)
            .any(|d| &d.id == id)
    };
    if !devices.iter().all(known) {
        return Err(refuse(Code::NotFound, "devices"));
    }
    for device in state.networks.iter_mut().flat_map(|n| &mut n.devices) {
        if devices.contains(&device.id) {
            device.exit = via;
        } else if device.exit == via {
            device.exit = ExitRef::Direct;
        }
    }
    Ok(())
}

fn exits_allowed(ctx: &Ctx) -> Done {
    if ctx.host.exits_and_engines_off {
        return Err(Code::TurnedOffByHost.into());
    }
    Ok(())
}

fn forestvpn_allowed(ctx: &Ctx) -> Done {
    exits_allowed(ctx)?;
    // Nothing of ForestVPN's router part is here, so no router is served.
    if ctx.forestvpn.openwrt || ctx.facts.openwrt {
        return Err(Code::PackageOwnsRouting.into());
    }
    Ok(())
}

fn may_spend(spend: bool, ctx: &Ctx) -> Done {
    if ctx.forestvpn.free && !spend {
        return Err(refuse(Code::FreeConnectionCost, "spend_connection"));
    }
    Ok(())
}

/// Exits stand in the order of their files.
fn insert_exit(state: &mut State, exit: Exit) {
    let id = exit.id();
    state.exits.retain(|e| e.id() != id);
    let at = state.exits.iter().position(|e| e.id() > id);
    state.exits.insert(at.unwrap_or(state.exits.len()), exit);
}

fn exit_name_free(state: &State, name: &Name, but: Option<ExitId>) -> Done {
    let taken = state.exits.iter().any(|e| {
        matches!(e, Exit::File { name: other, .. }
            if Some(e.id()) != but && same(other.as_str(), name.as_str()))
    });
    if taken {
        return Err(refuse(Code::NameTaken, "name"));
    }
    Ok(())
}

pub(super) fn add_exit(state: &mut State, new: &NewExit, ctx: &Ctx) -> Done {
    let (exit, devices) = match new {
        NewExit::File(new) => {
            exits_allowed(ctx)?;
            // fw4 knows no zone of an exit, and its devices would have no internet.
            if ctx.facts.openwrt {
                return Err(Code::EngineUnavailable.into());
            }
            exit_name_free(state, &new.name, None)?;
            let file = crate::provider::read(new.file.expose())?;
            let number = (7101..=7999)
                .filter_map(|n| ExitNumber::new(n).ok())
                .find(|&n| !state.exits.iter().any(|e| e.id() == ExitId::File(n)))
                .ok_or(refuse(Code::RangeFull, "name"))?;
            let exit = Exit::File {
                number,
                name: trimmed(&new.name),
                when_down: new.when_down,
                file,
            };
            (exit, &new.devices)
        }
        NewExit::ForestVpn(new) => {
            forestvpn_allowed(ctx)?;
            if !ctx.forestvpn.engine {
                return Err(Code::EngineMissing.into());
            }
            if !state.exits.iter().any(|e| e.id() == ExitId::ForestVpn) {
                may_spend(new.spend_connection, ctx)?;
            }
            let exit = Exit::ForestVpn {
                location: new.location.clone(),
                when_down: new.when_down,
            };
            (exit, &new.devices)
        }
    };
    let id = exit.id();
    insert_exit(state, exit);
    // A second call for ForestVPN adds its devices and takes nobody off.
    let mut all = devices.clone();
    all.extend(
        state
            .networks
            .iter()
            .flat_map(|n| &n.devices)
            .filter(|d| d.exit == ExitRef::Via(id))
            .map(|d| d.id.clone()),
    );
    assign(state, id, &all)
}

pub(super) fn edit_exit(
    state: &mut State,
    id: ExitId,
    tag: Etag,
    edit: &ExitEdit,
    ctx: &Ctx,
) -> Done {
    let found = state.exits.iter().find(|e| e.id() == id);
    let mut exit = found.ok_or(refuse(Code::NotFound, "id"))?.clone();
    if matches!(tag, Etag::Is(seen) if seen != etag(Tagged::Exit(&exit))) {
        return Err(Code::ChangedMeanwhile.into());
    }
    match &mut exit {
        Exit::File {
            name,
            when_down,
            file,
            ..
        } => {
            if edit.location.is_some() {
                return Err(refuse(Code::BadRequest, "location"));
            }
            if let Some(new) = &edit.name {
                exit_name_free(state, new, Some(id))?;
                *name = trimmed(new);
            }
            *when_down = edit.when_down.unwrap_or(*when_down);
            if let Some(text) = &edit.file {
                *file = crate::provider::read(text.expose())?;
            }
        }
        Exit::ForestVpn {
            location,
            when_down,
        } => {
            forestvpn_allowed(ctx)?;
            if edit.name.is_some() || edit.file.is_some() {
                return Err(refuse(Code::BadRequest, "name"));
            }
            if let Some(new) = edit.location.as_ref().filter(|new| *new != location) {
                may_spend(edit.spend_connection, ctx)?;
                *location = new.clone();
            }
            *when_down = edit.when_down.unwrap_or(*when_down);
        }
    }
    insert_exit(state, exit);
    match &edit.devices {
        Some(devices) => assign(state, id, devices),
        None => Ok(()),
    }
}

pub(super) fn remove_exit(state: &mut State, id: ExitId) -> Done {
    if !state.exits.iter().any(|e| e.id() == id) {
        return Err(refuse(Code::NotFound, "id"));
    }
    state.exits.retain(|e| e.id() != id);
    if state.server.new_device_exit == ExitRef::Via(id) {
        state.server.new_device_exit = ExitRef::Direct;
    }
    assign(state, id, &[])
}

pub(super) fn apps(state: &mut State, on: bool, spend: bool, ctx: &Ctx) -> Done {
    // Off is never refused, and saying again what is already so asks nothing.
    if on && !state.server.forestvpn_apps {
        forestvpn_allowed(ctx)?;
        if !ctx.forestvpn.apps_possible {
            return Err(Code::EngineUnavailable.into());
        }
        if !ctx.forestvpn.engine {
            return Err(Code::EngineMissing.into());
        }
        if !ctx.forestvpn.linked {
            return Err(Code::LinkNeeded.into());
        }
        if !state.exits.iter().any(|e| e.id() == ExitId::ForestVpn) {
            may_spend(spend, ctx)?;
        }
    }
    state.server.forestvpn_apps = on;
    Ok(())
}

fn admin<'a>(state: &'a mut State, name: &str) -> Result<&'a mut Admin, Refusal> {
    let found = state
        .admins
        .iter_mut()
        .find(|a| same(a.name.as_str(), name));
    found.ok_or(refuse(Code::NotFound, "admin"))
}

pub(super) fn set_password(state: &mut State, name: &str, hash: &PasswordHash) -> Done {
    let admin = admin(state, name)?;
    // An open setup link stays: who knows the old password could end each one by a new password
    // before the admin has used it.
    let (two_step, reset) = match &admin.login {
        AdminLogin::Active {
            two_step, reset, ..
        } => (two_step.clone(), *reset),
        AdminLogin::Invited(_) | AdminLogin::Preset { .. } => (None, None),
    };
    admin.login = AdminLogin::Active {
        password: hash.clone(),
        two_step,
        reset,
    };
    Ok(())
}

pub(super) fn set_two_step(state: &mut State, name: &str, set: &Option<TwoStep>) -> Done {
    match &mut admin(state, name)?.login {
        AdminLogin::Active { two_step, .. } => *two_step = set.clone(),
        _ => return Err(refuse(Code::NotFound, "admin")),
    }
    Ok(())
}

pub(super) fn add_admin(state: &mut State, new: &NewAdmin, ctx: &Ctx) -> Done {
    if admin(state, new.name.as_str()).is_ok() {
        return Err(refuse(Code::NameTaken, "name"));
    }
    state.admins.push(Admin {
        name: trimmed(&new.name),
        login: AdminLogin::Invited(Setup {
            hash: ctx.secret,
            until: ctx.now.wall.saturating_add(LINK_SECONDS),
        }),
    });
    Ok(())
}

pub(super) fn remove_admin(state: &mut State, name: &str) -> Done {
    admin(state, name)?;
    let claimed = !state.unclaimed();
    state.admins.retain(|a| !same(a.name.as_str(), name));
    // Who is only invited cannot log in yet, and with nobody who can the host may preset one.
    if state.admins.is_empty() || (claimed && state.unclaimed()) {
        return Err(Code::LastAdmin.into());
    }
    Ok(())
}

pub(super) fn add_token(state: &mut State, new: &NewToken, ctx: &Ctx) -> Done {
    if state
        .tokens
        .iter()
        .any(|t| same(t.name.as_str(), new.name.as_str()))
    {
        return Err(refuse(Code::NameTaken, "name"));
    }
    state.tokens.push(Token {
        name: trimmed(&new.name),
        kind: new.kind,
        hash: ctx.secret,
        made: ctx.now.wall,
    });
    Ok(())
}

pub(super) fn remove_token(state: &mut State, name: &str) -> Done {
    let before = state.tokens.len();
    state.tokens.retain(|t| !same(t.name.as_str(), name));
    if state.tokens.len() == before {
        return Err(refuse(Code::NotFound, "token"));
    }
    Ok(())
}

pub(super) fn admin_link(state: &mut State, name: Option<&Name>, setup: Setup) -> Done {
    if state.admins.is_empty() {
        // The first login: whoever opens the link says the name.
        let name = match name {
            Some(name) => trimmed(name),
            None => "admin".parse()?,
        };
        state.admins.push(Admin {
            name,
            login: AdminLogin::Invited(setup),
        });
        return Ok(());
    }
    let admin = match (name, state.admins.as_mut_slice()) {
        (Some(name), _) => admin(state, name.as_str())?,
        (None, [only]) => only,
        (None, _) => return Err(refuse(Code::NotFound, "admin")),
    };
    match &mut admin.login {
        AdminLogin::Active { reset, .. } => *reset = Some(setup),
        login => *login = AdminLogin::Invited(setup),
    }
    Ok(())
}

pub(super) fn welcome(
    state: &mut State,
    code: Hash,
    name: &Name,
    password: &PasswordHash,
    two_step: &Option<TwoStep>,
    ctx: &Ctx,
) -> Done {
    let open = |setup: &Setup| setup.hash == code && setup.until > ctx.now.wall;
    let at = state
        .admins
        .iter()
        .position(|a| match &a.login {
            AdminLogin::Invited(setup) => open(setup),
            AdminLogin::Active { reset, .. } => reset.as_ref().is_some_and(open),
            AdminLogin::Preset { .. } => false,
        })
        .ok_or(Code::LinkGone)?;
    let mut others = state.admins.iter().enumerate().filter(|(i, _)| *i != at);
    if others.any(|(_, a)| same(a.name.as_str(), name.as_str())) {
        return Err(refuse(Code::NameTaken, "name"));
    }
    let admin = state.admins.get_mut(at).ok_or(Code::LinkGone)?;
    admin.name = trimmed(name);
    admin.login = AdminLogin::Active {
        password: password.clone(),
        two_step: two_step.clone(),
        reset: None,
    };
    Ok(())
}

/// The password that the host preset makes the only admin, until somebody has chosen their own: a
/// first login that stopped before that is begun again with it.
pub(super) fn preset_admin(state: &mut State, name: &Name, password: &PasswordHash, until: u64) {
    if state.unclaimed() {
        state.admins = vec![Admin {
            name: trimmed(name),
            login: AdminLogin::Preset {
                password: password.clone(),
                until,
            },
        }];
    }
}

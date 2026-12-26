//! Devices and people.

use axum::extract::{Path, Request};
use axum::response::Response;

use wgrest_core::model::{Change, DeviceEdit, DeviceId, KeyFields, KeyOrLink, NewDevice, Who};
use wgrest_core::wire::{ClientKind, Do, Read};

use super::problem;
use crate::session::{body, body_of, named, Caller};

/// The fields of a new device; any other is refused.
const NEW_DEVICE: [&str; 11] = [
    "name",
    "network",
    "person",
    "note",
    "access",
    "dns",
    "exit",
    "ends",
    "site_lan",
    "public_key",
    "link",
];

/// Makes the change that `what` gives from the request, for who is logged in.
macro_rules! try_change {
    ($caller:ident, $what:expr) => {
        // Who is not logged in learns nothing about what else is wrong.
        match $caller.logged() {
            Ok(_) => match $what {
                Ok(change) => $caller.change(change).await,
                Err(refused) => refused,
            },
            Err(refused) => refused,
        }
    };
}
pub(crate) use try_change;

/// `POST /devices`.
pub(crate) async fn add(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let device: NewDevice = body_of(request, &NEW_DEVICE).await?;
            Ok::<_, Response>(Change::AddDevice(device))
        }
        .await
    )
}

pub(crate) async fn edit(caller: Caller, Path(id): Path<String>, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let id: DeviceId = named(&id)?;
            let etag = caller.if_match()?;
            let edit: DeviceEdit = body(request).await?;
            Ok::<_, Response>(Change::EditDevice { id, etag, edit })
        }
        .await
    )
}

/// The change that names one device and nothing else.
async fn on_device(caller: Caller, id: &str, change: fn(DeviceId) -> Change) -> Response {
    try_change!(caller, named(id).map(change))
}

pub(crate) async fn remove(caller: Caller, Path(id): Path<String>) -> Response {
    on_device(caller, &id, |id| Change::Remove(Who::Device(id))).await
}

pub(crate) async fn pause(caller: Caller, Path(id): Path<String>) -> Response {
    on_device(caller, &id, |id| Change::Pause(Who::Device(id))).await
}

pub(crate) async fn resume(caller: Caller, Path(id): Path<String>) -> Response {
    on_device(caller, &id, |id| Change::Resume(Who::Device(id))).await
}

pub(crate) async fn new_link(caller: Caller, Path(id): Path<String>) -> Response {
    on_device(caller, &id, Change::NewLink).await
}

pub(crate) async fn cancel_link(caller: Caller, Path(id): Path<String>) -> Response {
    on_device(caller, &id, Change::CancelLink).await
}

pub(crate) async fn replace(caller: Caller, Path(id): Path<String>, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let id: DeviceId = named(&id)?;
            let fields: KeyFields = body_of(request, &["public_key", "link"]).await?;
            let key = KeyOrLink::try_from(fields).map_err(|code| problem(code.into()))?;
            Ok::<_, Response>(Change::Replace { id, key })
        }
        .await
    )
}

pub(crate) async fn traffic(caller: Caller, Path(id): Path<String>) -> Response {
    match named(&id) {
        Ok(id) => caller.run(Do::Read(Read::Traffic(id))).await,
        Err(refused) => refused,
    }
}

/// The device's file for `?for=`, WireGuard if nothing is said.
pub(crate) async fn file(caller: Caller, Path(id): Path<String>) -> Response {
    let client = match caller.query("for") {
        None | Some("wireguard") => ClientKind::Wireguard,
        Some("fvpnq") => ClientKind::Fvpnq,
        Some(_) => return super::refuse(wgrest_core::code::Code::BadRequest, "for"),
    };
    match named(&id) {
        Ok(device) => {
            let read = Read::DeviceFile { device, client };
            caller.run(Do::Read(read)).await
        }
        Err(refused) => refused,
    }
}

pub(crate) async fn pause_person(caller: Caller, Path(name): Path<String>) -> Response {
    caller.change(Change::Pause(Who::Person(name))).await
}

pub(crate) async fn resume_person(caller: Caller, Path(name): Path<String>) -> Response {
    caller.change(Change::Resume(Who::Person(name))).await
}

pub(crate) async fn remove_person(caller: Caller, Path(name): Path<String>) -> Response {
    caller.change(Change::Remove(Who::Person(name))).await
}

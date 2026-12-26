//! Networks and the files found on the server.

use axum::extract::{Path, Request};
use axum::response::Response;

use wgrest_core::model::{Change, IfName, NetworkEdit, NewNetwork};
use wgrest_core::wire::{AdoptAsk, AdoptBody, Do, FileSeen, Read, SeenBody};

use super::devices::try_change;
use crate::session::{body, named, Caller};

pub(crate) async fn add(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let network: NewNetwork = body(request).await?;
            Ok::<_, Response>(Change::AddNetwork(network))
        }
        .await
    )
}

pub(crate) async fn edit(caller: Caller, Path(name): Path<String>, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let name: IfName = named(&name)?;
            let etag = caller.if_match()?;
            let edit: NetworkEdit = body(request).await?;
            Ok::<_, Response>(Change::EditNetwork { name, etag, edit })
        }
        .await
    )
}

/// The change that names one network and nothing else.
async fn on_network(caller: Caller, name: &str, change: fn(IfName) -> Change) -> Response {
    try_change!(caller, named(name).map(change))
}

pub(crate) async fn remove(caller: Caller, Path(name): Path<String>) -> Response {
    on_network(caller, &name, Change::RemoveNetwork).await
}

pub(crate) async fn stop(caller: Caller, Path(name): Path<String>) -> Response {
    on_network(caller, &name, Change::Stop).await
}

pub(crate) async fn start(caller: Caller, Path(name): Path<String>) -> Response {
    on_network(caller, &name, Change::Start).await
}

/// One document about the network or file of this name.
async fn about(caller: Caller, name: &str, read: fn(IfName) -> Read) -> Response {
    match named(name) {
        Ok(name) => caller.run(Do::Read(read(name))).await,
        Err(refused) => refused,
    }
}

pub(crate) async fn file(caller: Caller, Path(name): Path<String>) -> Response {
    about(caller, &name, Read::NetworkFile).await
}

pub(crate) async fn found(caller: Caller) -> Response {
    caller.run(Do::Read(Read::Files)).await
}

pub(crate) async fn found_one(caller: Caller, Path(name): Path<String>) -> Response {
    about(caller, &name, Read::File).await
}

pub(crate) async fn adopt(caller: Caller, Path(name): Path<String>, request: Request) -> Response {
    let ask = async {
        caller.logged()?;
        let file: IfName = named(&name)?;
        let AdoptBody { seen_commands } = body(request).await?;
        Ok::<_, Response>(AdoptAsk {
            file,
            seen_commands,
            confirm_now: caller.confirm_now(),
        })
    };
    match ask.await {
        Ok(ask) => caller.run(Do::Adopt(ask)).await,
        Err(refused) => refused,
    }
}

/// `apply` and `undo` say which text was shown.
async fn decide(caller: Caller, name: &str, request: Request, act: fn(FileSeen) -> Do) -> Response {
    let ask = async {
        caller.logged()?;
        let file: IfName = named(name)?;
        let SeenBody { seen } = body(request).await?;
        Ok::<_, Response>(FileSeen {
            file,
            seen,
            confirm_now: caller.confirm_now(),
        })
    };
    match ask.await {
        Ok(ask) => caller.run(act(ask)).await,
        Err(refused) => refused,
    }
}

pub(crate) async fn apply(caller: Caller, Path(name): Path<String>, request: Request) -> Response {
    decide(caller, &name, request, Do::Apply).await
}

pub(crate) async fn undo(caller: Caller, Path(name): Path<String>, request: Request) -> Response {
    decide(caller, &name, request, Do::Undo).await
}

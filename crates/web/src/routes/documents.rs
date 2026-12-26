//! Documents, the change log and the confirm of a risky change.

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use tokio::sync::{mpsc, OwnedSemaphorePermit};

use wgrest_core::code::Code;
use wgrest_core::wire::{Answer, ConfirmAsk, Do, Document, Read};

use super::problem;
use crate::keeper_link::Watch;
use crate::session::{body, slow_down, Caller};

/// How often a stream says that it is there.
const BEAT: Duration = Duration::from_secs(20);

pub(crate) async fn metrics(caller: Caller) -> Response {
    caller.run(Do::Metrics).await
}

pub(crate) async fn state(caller: Caller) -> Response {
    caller.run(Do::Read(Read::State)).await
}

pub(crate) async fn live(caller: Caller) -> Response {
    caller.run(Do::Read(Read::Live)).await
}

pub(crate) async fn log(caller: Caller) -> Response {
    caller.run(Do::Read(Read::Log)).await
}

pub(crate) async fn confirm(caller: Caller, request: Request) -> Response {
    let ask = async {
        caller.logged()?;
        body::<ConfirmAsk>(request).await
    };
    match ask.await {
        Ok(ask) => caller.run(Do::Confirm(ask)).await,
        Err(refused) => refused,
    }
}

/// One stream of `/events`. Dropped with its connection, which frees its place, ends the
/// sender and with it the watch at the keeper.
struct Events {
    lines: mpsc::Receiver<String>,
    sender: tokio::task::JoinHandle<()>,
    _place: OwnedSemaphorePermit,
}

impl Drop for Events {
    fn drop(&mut self) {
        self.sender.abort();
    }
}

impl Stream for Events {
    type Item = Result<String, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.lines.poll_recv(context).map(|line| line.map(Ok))
    }
}

/// Whole documents, on a change and at most every 2 s, or 10 s for a server with many devices;
/// a comment every 20 s. Ends when the keeper ends the watch.
async fn send(mut watch: Watch, mut next: Answer, lines: mpsc::Sender<String>) {
    loop {
        let Answer::Doc(Document::Live(live)) = next else {
            return;
        };
        let Ok(json) = serde_json::to_string(&live) else {
            return;
        };
        if lines.send(format!("data: {json}\n\n")).await.is_err() {
            return;
        }
        let gap = if live.devices.len() > 200 { 10 } else { 2 };
        tokio::time::sleep(Duration::from_secs(gap)).await;
        // Ended while it slept: what still lies there was for a login that is gone.
        if watch.answers.is_closed() {
            return;
        }
        next = loop {
            match tokio::time::timeout(BEAT, watch.answers.recv()).await {
                Ok(Some(mut answer)) => {
                    // Only the newest counts.
                    while let Ok(newer) = watch.answers.try_recv() {
                        answer = newer;
                    }
                    break answer;
                }
                Ok(None) => return,
                Err(_) => {
                    if lines.send(":\n\n".to_owned()).await.is_err() {
                        return;
                    }
                }
            }
        };
    }
}

pub(crate) async fn events(caller: Caller) -> Response {
    let auth = match caller.logged() {
        Ok(auth) => auth,
        Err(refused) => return refused,
    };
    let via = caller.via.clone();
    let watch = caller
        .app
        .keeper
        .watch(via, Some(auth), Do::Watch(Read::Live));
    let Some(mut watch) = watch else {
        return problem(Code::KeeperAway.into());
    };
    let first = tokio::time::timeout(Duration::from_secs(30), watch.answers.recv()).await;
    let first = match first {
        Ok(Some(Answer::Error(refused))) => return problem(refused),
        Ok(Some(first)) => first,
        _ => return problem(Code::KeeperAway.into()),
    };
    // Taken last, or who is not let in could hold them all.
    let Ok(place) = caller.app.streams.clone().try_acquire_owned() else {
        return problem(slow_down(BEAT.as_secs()));
    };
    let (lines, receiver) = mpsc::channel(1);
    let events = Events {
        lines: receiver,
        sender: tokio::spawn(send(watch, first, lines)),
        _place: place,
    };
    let kind = [(header::CONTENT_TYPE, "text/event-stream")];
    (kind, Body::from_stream(events)).into_response()
}

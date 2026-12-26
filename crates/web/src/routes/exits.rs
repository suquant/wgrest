//! Exits and ForestVPN's engine.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path as FsPath, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_core::Stream;
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;

use wgrest_core::code::Code;
use wgrest_core::model::{
    Change, ExitEdit, ExitId, NewExit, NewFileExit, NewForestVpnExit, Secret,
};
use wgrest_core::wire::{
    Answer, Do, ForestVpnAsk, Read, ENGINE_ARCHIVE, ENGINE_LARGEST, ENGINE_LIST, ENGINE_SIGNATURE,
};

use super::devices::try_change;
use super::{problem, refuse};
use crate::session::{body, large, named, Caller};

/// A provider's file is a text with a few keys.
const EXIT_FILE: usize = 256 * 1024;

pub(crate) async fn add(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let exit: NewFileExit = large(&caller, request, EXIT_FILE).await?;
            Ok::<_, Response>(Change::AddExit(NewExit::File(exit)))
        }
        .await
    )
}

/// The edit of one exit, which may carry a new file.
async fn edit_exit(caller: Caller, id: ExitId, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let etag = caller.if_match()?;
            let edit: ExitEdit = large(&caller, request, EXIT_FILE).await?;
            Ok::<_, Response>(Change::EditExit { id, etag, edit })
        }
        .await
    )
}

pub(crate) async fn edit(caller: Caller, Path(id): Path<String>, request: Request) -> Response {
    match caller.logged().and_then(|_| named(&id)) {
        Ok(id) => edit_exit(caller, id, request).await,
        Err(refused) => refused,
    }
}

pub(crate) async fn remove(caller: Caller, Path(id): Path<String>) -> Response {
    try_change!(caller, named(&id).map(Change::RemoveExit))
}

pub(crate) async fn forestvpn_add(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let exit: NewForestVpnExit = body(request).await?;
            Ok::<_, Response>(Change::AddExit(NewExit::ForestVpn(exit)))
        }
        .await
    )
}

pub(crate) async fn forestvpn_edit(caller: Caller, request: Request) -> Response {
    edit_exit(caller, ExitId::ForestVpn, request).await
}

pub(crate) async fn forestvpn_remove(caller: Caller) -> Response {
    caller.change(Change::RemoveExit(ExitId::ForestVpn)).await
}

pub(crate) async fn locations(caller: Caller) -> Response {
    caller.run(Do::Read(Read::Locations)).await
}

pub(crate) async fn pair(caller: Caller) -> Response {
    caller.run(Do::Forestvpn(ForestVpnAsk::Pair)).await
}

pub(crate) async fn pair_end(caller: Caller) -> Response {
    caller.run(Do::Forestvpn(ForestVpnAsk::PairEnd)).await
}

/// The body of `POST /exits/forestvpn/link`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    account: Secret,
}

pub(crate) async fn link(caller: Caller, request: Request) -> Response {
    let account = async {
        caller.logged()?;
        body::<Account>(request).await
    };
    match account.await {
        Ok(Account { account }) => caller.run(Do::Forestvpn(ForestVpnAsk::Link(account))).await,
        Err(refused) => refused,
    }
}

pub(crate) async fn unlink(caller: Caller) -> Response {
    caller.run(Do::Forestvpn(ForestVpnAsk::Unlink)).await
}

/// The body of `POST /exits/forestvpn/apps`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spend {
    #[serde(default)]
    spend_connection: bool,
}

pub(crate) async fn apps_on(caller: Caller, request: Request) -> Response {
    try_change!(
        caller,
        async {
            let Spend { spend_connection } = body(request).await?;
            Ok::<_, Response>(Change::ForestVpnApps {
                on: true,
                spend_connection,
            })
        }
        .await
    )
}

pub(crate) async fn apps_off(caller: Caller) -> Response {
    let change = Change::ForestVpnApps {
        on: false,
        spend_connection: false,
    };
    caller.change(change).await
}

pub(crate) async fn engine(caller: Caller) -> Response {
    caller.run(Do::Read(Read::Engine)).await
}

pub(crate) async fn engine_remove(caller: Caller) -> Response {
    caller.run(Do::EngineRemove).await
}

/// Where the engine's files wait for the keeper, in web's folder.
pub(crate) const INCOMING: &str = "incoming";
/// The three files of a release, by their `?name=`.
const FILES: [(&str, &str); 3] = [
    ("manifest", ENGINE_LIST),
    ("signature", ENGINE_SIGNATURE),
    ("archive", ENGINE_ARCHIVE),
];
/// For all of it, so that nobody holds up the next one for ever.
pub(crate) const UPLOAD_TIME: Duration = Duration::from_secs(15 * 60);

/// Installs what was uploaded, or else fetches the files first. The keeper is asked before that
/// too: it may want the password again, or the host may have switched engines off.
pub(crate) async fn engine_install(caller: Caller) -> Response {
    if let Err(refused) = caller.logged() {
        return refused;
    }
    // It goes on when the browser that asked goes away.
    let all = tokio::spawn(async move {
        // One at a time, the keeper's look included: it empties the folder, so a second request
        // would take away what the first one has fetched so far.
        static ONE: Mutex<()> = Mutex::const_new(());
        let Ok(_one) = ONE.try_lock() else {
            return problem(Code::Busy.into());
        };
        let (via, auth) = (caller.via.clone(), caller.auth.clone());
        match caller.app.keeper.ask(via, auth, Do::EngineInstall).await {
            Some(Answer::Error(refused)) if refused.code == Code::NotFound => {}
            Some(Answer::Error(refused)) => return problem(refused),
            Some(_) => return StatusCode::NO_CONTENT.into_response(),
            None => return problem(Code::KeeperAway.into()),
        }
        #[cfg(feature = "tls")]
        {
            let fetched = crate::engine::fetch(&caller.app).await;
            let answer = match fetched {
                Ok(()) => caller.run(Do::EngineInstall).await,
                Err(code) => problem(code.into()),
            };
            // The keeper empties the folder when it looks; after a fetch that failed it never does.
            for (_, name) in FILES {
                let _ = std::fs::remove_file(FsPath::new(INCOMING).join(name));
            }
            crate::acme::report(&caller.app, None).await;
            answer
        }
        #[cfg(not(feature = "tls"))]
        problem(Code::DownloadUnlicensed.into())
    });
    let failed = |_| problem(Code::DownloadFailed.into());
    all.await.unwrap_or_else(failed)
}

/// One upload at a time, so that the disk never holds more than one that is not whole.
static UPLOADING: Mutex<()> = Mutex::const_new(());

/// The file of an upload that is not whole yet. It goes with its request.
struct Part(PathBuf);

impl Drop for Part {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Streams a body into a file beside `path` and puts it in place once it is whole.
// ponytail: blocking writes on the one thread, in pieces as they arrive.
pub(crate) async fn store(body: Body, path: &FsPath, within: Duration) -> Result<(), Code> {
    let _one = UPLOADING.lock().await;
    let end = Instant::now() + within;
    let part = Part(path.with_extension("part"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(&part.0)
        .map_err(|_| Code::DiskFull)?;
    let mut stream = body.into_data_stream();
    let mut size = 0;
    loop {
        let piece = std::future::poll_fn(|c| Pin::new(&mut stream).poll_next(c));
        let soon = Instant::now() + Duration::from_secs(30);
        let piece = tokio::time::timeout_at(soon.min(end), piece);
        let Some(piece) = piece.await.map_err(|_| Code::BadRequest)? else {
            break;
        };
        let piece = piece.map_err(|_| Code::BadRequest)?;
        size += piece.len();
        if size > ENGINE_LARGEST {
            return Err(Code::TooLarge);
        }
        file.write_all(&piece).map_err(|_| Code::DiskFull)?;
    }
    std::fs::rename(&part.0, path).map_err(|_| Code::DiskFull)
}

pub(crate) async fn engine_file(caller: Caller, request: Request) -> Response {
    let name = caller.query("name");
    let file = FILES.iter().find(|f| Some(f.0) == name);
    let done = async {
        caller.known().await?;
        let (_, file) = file.ok_or_else(|| refuse(Code::BadRequest, "name"))?;
        std::fs::create_dir_all(INCOMING).map_err(|_| problem(Code::DiskFull.into()))?;
        let path = FsPath::new(INCOMING).join(file);
        let stored = store(request.into_body(), &path, UPLOAD_TIME).await;
        stored.map_err(|code| problem(code.into()))
    };
    match done.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(refused) => refused,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A body that never ends and never says anything.
    struct Silent;

    impl Stream for Silent {
        type Item = Result<Vec<u8>, std::convert::Infallible>;

        fn poll_next(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }

    #[test]
    fn an_upload_ends_whatever_its_sender_does() {
        let path = std::env::temp_dir().join(format!("web-upload-{}", std::process::id()));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build();
        runtime.unwrap().block_on(async {
            let soon = Duration::from_millis(50);
            let silent = store(Body::from_stream(Silent), &path, soon);
            let ended = tokio::time::timeout(Duration::from_secs(5), silent).await;
            assert_eq!(ended.unwrap(), Err(Code::BadRequest));
            // And the next one has its turn.
            store(Body::from("whole"), &path, soon).await.unwrap();
        });
        assert_eq!(std::fs::read(&path).unwrap(), b"whole");
        std::fs::remove_file(path).unwrap();
    }
}

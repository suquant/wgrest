//! What needs no login, and logging out.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;

use wgrest_core::wire::{
    Answer, Do, LinkCode, LinkUse, LinkWatch, Login, LoginDoc, SessionDoc, Via, Welcome,
};

use super::problem;
use super::settings::ends_logins;
use crate::server::App;
use crate::session::{body, json, reply, with_cookie, without_cookie, Caller};

/// 204, or 503 when the keeper is away.
pub(crate) async fn healthz(State(app): State<Arc<App>>) -> StatusCode {
    // No browser stands behind this question.
    let via = Via {
        ip: None,
        https: false,
        connection: 0,
        host: None,
    };
    match app.keeper.ask(via, None, Do::Hello).await {
        Some(Answer::Hello(_)) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// A login or a first login: the session in the body, the page cookie in its header.
async fn enter(caller: &Caller, act: Do) -> Response {
    match caller.ask(act).await {
        Ok(Answer::Session(session)) => {
            let doc = SessionDoc {
                session: session.session.clone(),
                until: session.until,
            };
            with_cookie(json(&doc), &session, caller.via.https)
        }
        Ok(Answer::Choose(choose)) => json(&LoginDoc::Choose { choose }),
        Ok(_) => problem(wgrest_core::code::Code::KeeperAway.into()),
        Err(refused) => refused,
    }
}

pub(crate) async fn login(caller: Caller, request: Request) -> Response {
    match body::<Login>(request).await {
        Ok(login) => enter(&caller, Do::Login(login)).await,
        Err(refused) => refused,
    }
}

pub(crate) async fn welcome(caller: Caller, request: Request) -> Response {
    match body::<Welcome>(request).await {
        Ok(welcome) => {
            let response = enter(&caller, Do::Welcome(welcome)).await;
            ends_logins(&caller, response)
        }
        Err(refused) => refused,
    }
}

pub(crate) async fn logout(caller: Caller) -> Response {
    let response = caller.run(Do::Logout).await;
    if !response.status().is_success() {
        return response;
    }
    caller.app.keeper.end_watches();
    without_cookie(response, caller.via.https)
}

/// One message that the code in its body is the only login for.
async fn open(caller: Caller, act: Result<Do, Response>) -> Response {
    let answer = async { caller.ask(act?).await };
    match answer.await {
        Ok(answer) => reply(answer, &Default::default()),
        Err(refused) => refused,
    }
}

pub(crate) async fn link_open(caller: Caller, request: Request) -> Response {
    let act = body::<LinkCode>(request).await.map(Do::LinkOpen);
    open(caller, act).await
}

pub(crate) async fn link_use(caller: Caller, request: Request) -> Response {
    let act = body::<LinkUse>(request).await.map(Do::LinkUse);
    open(caller, act).await
}

pub(crate) async fn link_watch(caller: Caller, request: Request) -> Response {
    let act = body::<LinkWatch>(request).await.map(Do::LinkWatch);
    open(caller, act).await
}

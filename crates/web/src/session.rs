//! What one request carries: who asks, what it sends, and the answer to it.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{FromRequestParts, Request};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use wgrest_core::code::{Code, Value::Number};
use wgrest_core::model::{Change, Secret};
use wgrest_core::wire::{Answer, Auth, ChangeAsk, Do, Document, Problem, Session, Via};

use crate::routes::{problem, refuse};
use crate::server::{host_name, App, Peer};

/// The most that a request's body may be, unless its route says more.
pub(crate) const SMALL: usize = 64 * 1024;

/// Who asks and how.
pub(crate) struct Caller {
    pub(crate) app: Arc<App>,
    pub(crate) peer: Peer,
    pub(crate) via: Via,
    pub(crate) auth: Option<Auth>,
    headers: HeaderMap,
    query: String,
}

/// Too much at once: try again in so many seconds.
pub(crate) fn slow_down(retry_in: u64) -> Problem {
    Problem {
        values: [("retry_in".to_owned(), Number(retry_in))].into(),
        ..Code::SlowDown.into()
    }
}

/// The session or token of a request.
fn auth(headers: &HeaderMap) -> Option<Auth> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let secret = value.strip_prefix("Bearer ")?;
    let secret = Secret::new(secret.to_owned());
    Some(if secret.expose().starts_with("wgr_") {
        Auth::Token(secret)
    } else {
        Auth::Session(secret)
    })
}

/// What the keeper is told of a request. A forwarded address counts only from a proxy (on this
/// machine, or in the range that was named), and of its list only the last entry, which the proxy
/// itself added.
pub(crate) fn via(app: &App, peer: Peer, headers: &HeaderMap) -> Via {
    let config = app.config();
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let ip: Option<IpAddr> = if config.is_proxy(peer.ip) {
        let mut lines = headers.get_all("x-forwarded-for").into_iter();
        let last = lines.next_back().and_then(|v| v.to_str().ok());
        last.and_then(|list| list.rsplit(',').next()?.trim().parse().ok())
    } else {
        Some(peer.ip)
    };
    Via {
        ip,
        https: config.proxied || peer.tls,
        connection: peer.number,
        host: text("host").and_then(|h| host_name(h).parse().ok()),
    }
}

impl FromRequestParts<Arc<App>> for Caller {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Response> {
        let peer = parts.extensions.get::<Peer>().copied();
        let peer = peer.ok_or_else(|| problem(Code::NotReady.into()))?;
        Ok(Self {
            app: app.clone(),
            peer,
            via: via(app, peer, &parts.headers),
            auth: auth(&parts.headers),
            query: parts.uri.query().unwrap_or_default().to_owned(),
            headers: parts.headers.clone(),
        })
    }
}

/// A document with its tag, or 304 to who has it already.
fn tagged(doc: &impl Serialize, headers: &HeaderMap) -> Response {
    let Ok(body) = serde_json::to_vec(doc) else {
        return problem(Code::NotReady.into());
    };
    let tag = tag(&body);
    if seen(headers, &tag) {
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, tag)]).into_response();
    }
    let kind = "application/json".to_owned();
    ([(header::CONTENT_TYPE, kind), (header::ETAG, tag)], body).into_response()
}

/// The `ETag` of some bytes.
pub(crate) fn tag(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let half = digest.as_ref().iter().take(12);
    let hex: String = half.map(|b| format!("{b:02x}")).collect();
    format!("\"{hex}\"")
}

/// Whether `If-None-Match` names this tag.
pub(crate) fn seen(headers: &HeaderMap, tag: &str) -> bool {
    let sent = headers.get(header::IF_NONE_MATCH);
    let sent = sent.and_then(|v| v.to_str().ok()).unwrap_or_default();
    sent.split(',')
        .any(|one| one.trim().trim_start_matches("W/") == tag)
}

fn text(kind: &'static str, body: String) -> Response {
    ([(header::CONTENT_TYPE, kind)], body).into_response()
}

/// A value as the body of an answer. Not axum's `Json`: that writes into another buffer, and
/// every type that is answered would be in the program twice.
pub(crate) fn json<T: Serialize>(what: &T) -> Response {
    match serde_json::to_vec(what) {
        Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

const PLAIN: &str = "text/plain; charset=utf-8";

/// The answer of the keeper as the API gives it.
pub(crate) fn reply(answer: Answer, headers: &HeaderMap) -> Response {
    match answer {
        Answer::Written(written) => json(&written),
        Answer::Done => StatusCode::NO_CONTENT.into_response(),
        Answer::Check(check) => json(&check),
        Answer::Pairing(pair) => json(&pair),
        Answer::Backup(bundle) => json(&bundle),
        Answer::Link(link) => json(&link),
        Answer::LinkUsed(used) => json(&used),
        Answer::LinkState(state) => json(&state),
        Answer::Metrics(numbers) => text("text/plain; version=0.0.4; charset=utf-8", numbers),
        Answer::Error(refused) => problem(refused),
        Answer::Doc(doc) => match doc {
            Document::State(doc) => tagged(&doc, headers),
            Document::Live(doc) => tagged(&doc, headers),
            Document::NetworkFile(file) => text(PLAIN, file),
            Document::Report(report) => text(PLAIN, report),
            Document::Files(doc) => json(&doc),
            Document::File(doc) => json(&doc),
            Document::Log(doc) => json(&doc),
            Document::Engine(doc) => json(&doc),
            Document::Traffic(doc) => json(&doc),
            Document::Locations(doc) => json(&doc),
            Document::DeviceFile(doc) => json(&doc),
        },
        // No route asks for one of these.
        _ => problem(Code::KeeperAway.into()),
    }
}

impl Caller {
    /// The login, which every route but the public ones needs before anything is read.
    pub(crate) fn logged(&self) -> Result<Auth, Response> {
        let auth = self.auth.clone();
        auth.ok_or_else(|| problem(Code::LoginNeeded.into()))
    }

    /// The keeper's answer to one message; a refusal comes as the error.
    pub(crate) async fn ask(&self, act: Do) -> Result<Answer, Response> {
        let via = self.via.clone();
        match self.app.keeper.ask(via, self.auth.clone(), act).await {
            Some(Answer::Error(refused)) => Err(problem(refused)),
            Some(answer) => Ok(answer),
            None => Err(problem(Code::KeeperAway.into())),
        }
    }

    /// One message for who is logged in, answered as the keeper answered.
    pub(crate) async fn run(&self, act: Do) -> Response {
        let answer = async {
            self.logged()?;
            self.ask(act).await
        };
        match answer.await {
            Ok(answer) => {
                // Only a new connection proves that the way in still works.
                let waits = matches!(&answer, Answer::Written(w) if w.confirm.is_some());
                let mut response = reply(answer, &self.headers);
                if waits {
                    let close = HeaderValue::from_static("close");
                    response.headers_mut().insert(header::CONNECTION, close);
                    self.app.close_connections();
                }
                response
            }
            Err(refused) => refused,
        }
    }

    /// Before a large body is read or an outside service is asked: whether the keeper knows
    /// this login at all. Whether it may do the thing is the keeper's to say afterwards.
    pub(crate) async fn known(&self) -> Result<(), Response> {
        self.logged()?;
        let engine = Do::Read(wgrest_core::wire::Read::Engine);
        let via = self.via.clone();
        match self.app.keeper.ask(via, self.auth.clone(), engine).await {
            Some(Answer::Error(refused)) if refused.code == Code::LoginNeeded => {
                Err(problem(refused))
            }
            Some(_) => Ok(()),
            None => Err(problem(Code::KeeperAway.into())),
        }
    }

    /// A change to the state.
    pub(crate) async fn change(&self, change: Change) -> Response {
        let act = Do::Change(ChangeAsk {
            change,
            confirm_now: self.confirm_now(),
        });
        self.run(act).await
    }

    /// A script that cannot confirm on a second connection says so with its token.
    pub(crate) fn confirm_now(&self) -> bool {
        matches!(self.auth, Some(Auth::Token(_)))
            && self.query.split('&').any(|p| p == "confirm=now")
    }

    /// The value of one name in the query.
    pub(crate) fn query(&self, name: &str) -> Option<&str> {
        let pairs = self.query.split('&').filter_map(|p| p.split_once('='));
        pairs.into_iter().find(|p| p.0 == name).map(|p| p.1)
    }

    /// The tag of `If-Match`, which every `PATCH` needs.
    pub(crate) fn if_match<T: std::str::FromStr>(&self) -> Result<T, Response> {
        let tag = self.headers.get(header::IF_MATCH);
        let tag = tag.and_then(|v| v.to_str().ok());
        let tag = tag.ok_or_else(|| problem(Code::EtagNeeded.into()))?;
        tag.trim_matches('"')
            .parse()
            .map_err(|_| problem(Code::ChangedMeanwhile.into()))
    }
}

/// The id or name in the address of a route; what cannot be one is not there.
pub(crate) fn named<T: std::str::FromStr>(text: &str) -> Result<T, Response> {
    text.parse().map_err(|_| problem(Code::NotFound.into()))
}

/// The code of a value that a type refused: its error message starts with the code's word.
fn code_of(error: &serde_json::Error) -> Code {
    let message = error.to_string();
    Code::ALL
        .iter()
        .copied()
        .find(|c| message.split_whitespace().next() == Some(c.as_str()))
        .unwrap_or(Code::BadRequest)
}

/// A body as bytes: at most `most` of them, all within the time.
pub(crate) async fn bytes(body: Body, most: usize, within: u64) -> Result<Vec<u8>, Response> {
    let bad = || problem(Code::BadRequest.into());
    let read = tokio::time::timeout(Duration::from_secs(within), to_bytes(body, most));
    let bytes = read.await.map_err(|_| bad())?.map_err(|e| {
        let source = std::error::Error::source(&e).map(ToString::to_string);
        match source.as_deref() {
            Some("length limit exceeded") => problem(Code::TooLarge.into()),
            _ => bad(),
        }
    })?;
    Ok(bytes.into())
}

/// A JSON object as `T`. `known` names the fields for a type that would take any.
async fn parse<T: DeserializeOwned>(
    request: Request,
    most: usize,
    within: u64,
    known: Option<&[&str]>,
) -> Result<T, Response> {
    let bad = || problem(Code::BadRequest.into());
    let json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(';').next().map(str::trim) == Some("application/json"));
    if !json {
        return Err(bad());
    }
    let bytes = bytes(request.into_body(), most, within).await?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    let fields = value.as_object().ok_or_else(bad)?;
    if let Some(known) = known {
        if let Some(unknown) = fields.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(refuse(Code::BadRequest, unknown));
        }
    }
    serde_json::from_value(value).map_err(|e| problem(Problem::from(code_of(&e))))
}

/// A body of at most 64 KiB, sent within 10 s.
pub(crate) async fn body<T: DeserializeOwned>(request: Request) -> Result<T, Response> {
    parse(request, SMALL, 10, None).await
}

/// The same for a type that does not refuse unknown fields itself.
pub(crate) async fn body_of<T: DeserializeOwned>(
    request: Request,
    known: &[&str],
) -> Result<T, Response> {
    parse(request, SMALL, 10, Some(known)).await
}

/// A body that carries a file, for who is logged in only.
pub(crate) async fn large<T: DeserializeOwned>(
    caller: &Caller,
    request: Request,
    most: usize,
) -> Result<T, Response> {
    caller.known().await?;
    parse(request, most, 60, None).await
}

/// The name of the page cookie: with `__Host-` a browser takes it only from this very origin
/// over TLS.
fn cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-page"
    } else {
        "page"
    }
}

/// The page cookie of a request.
pub(crate) fn cookie(headers: &HeaderMap, secure: bool) -> Option<Secret> {
    let name = cookie_name(secure);
    let all = headers.get_all(header::COOKIE).into_iter();
    all.filter_map(|v| v.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|pair| pair.0 == name)
        .map(|pair| Secret::new(pair.1.to_owned()))
}

fn set_cookie(value: &str, secure: bool, seconds: u64) -> Option<HeaderValue> {
    let secured = if secure { "; Secure" } else { "" };
    let name = cookie_name(secure);
    let line =
        format!("{name}={value}; Path=/; Max-Age={seconds}; HttpOnly; SameSite=Strict{secured}");
    HeaderValue::from_str(&line).ok()
}

/// Gives the answer of a login its page cookie, which no script sees.
pub(crate) fn with_cookie(mut response: Response, session: &Session, secure: bool) -> Response {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let seconds = session.until.saturating_sub(now.map_or(0, |d| d.as_secs()));
    if let Some(value) = set_cookie(session.cookie.expose(), secure, seconds) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

/// Takes the page cookie back.
pub(crate) fn without_cookie(mut response: Response, secure: bool) -> Response {
    if let Some(value) = set_cookie("", secure, 0) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

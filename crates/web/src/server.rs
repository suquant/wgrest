//! The process: takes its sockets from the keeper and serves HTTP or HTTPS on them.

use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{Extension, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{watch, Semaphore};
use tokio::time::Sleep;

use wgrest_core::code::Code;
use wgrest_core::model::{Certificate, HostName};
use wgrest_core::tunnel::IpNet;
use wgrest_core::wire::Listen;

use crate::assets::{self, Site};
use crate::keeper_link::{KeeperLink, Listens};
use crate::routes;

mod places;

use places::Places;

pub use crate::keeper_link::Receive;

/// Streams of `/events` at once.
const STREAMS: usize = 16;
/// The largest head: a browser sends the cookies of every other program on this address too.
const LARGEST_HEAD: usize = 32 * 1024;
/// For a head, and for a handshake.
const HEAD: Duration = Duration::from_secs(10);
/// For a write that nobody takes.
const STALL: Duration = Duration::from_secs(30);

/// How this server is to be served, as the keeper last said.
#[derive(Debug, Default)]
// A build without TLS has no certificate to look after and downloads nothing.
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
pub(crate) struct Config {
    /// The `Host` names that are answered beside any address and `localhost`.
    pub(crate) names: Vec<HostName>,
    /// A proxy in front serves the page over HTTPS.
    pub(crate) proxied: bool,
    /// Where a proxy on another machine connects from, over TLS as anybody does.
    pub(crate) proxy_from: Option<IpNet>,
    /// The sockets speak TLS.
    pub(crate) tls: bool,
    /// The ranges of the networks.
    pub(crate) inside: Vec<IpNet>,
    /// The ports of the sockets.
    pub(crate) ports: Vec<u16>,
    /// Whether to look for a newer version.
    pub(crate) security_notice: bool,
    /// The certificate mode.
    pub(crate) certificate: Option<Certificate>,
}

impl Config {
    fn from(listen: &Listen) -> Self {
        let proxied = matches!(listen.certificate, Certificate::Off(_));
        let mut names = listen.names.clone();
        names.extend(listen.certificate.name().cloned());
        Self {
            names,
            proxied,
            proxy_from: match listen.certificate {
                Certificate::Proxy { from, .. } => Some(from),
                _ => None,
            },
            tls: cfg!(feature = "tls") && !proxied,
            inside: listen.inside.clone(),
            ports: listen.sockets.iter().map(SocketAddr::port).collect(),
            security_notice: listen.security_notice,
            certificate: Some(listen.certificate.clone()),
        }
    }

    /// Whether this peer is a proxy, whose word is taken for the address that it stands for.
    pub(crate) fn is_proxy(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        (self.proxied && peer.is_loopback()) || self.proxy_from.is_some_and(|n| n.contains(peer))
    }
}

/// What every request sees.
pub(crate) struct App {
    pub(crate) keeper: Arc<KeeperLink>,
    config: RwLock<Config>,
    places: Arc<Places>,
    pub(crate) streams: Arc<Semaphore>,
    /// Sent to when every connection is to close.
    closing: watch::Sender<()>,
    pub(crate) site: Site,
    /// The keeper said something new about how to serve.
    #[cfg(feature = "tls")]
    pub(crate) listened: tokio::sync::Notify,
    #[cfg(feature = "tls")]
    pub(crate) certs: Arc<crate::tls::Certs>,
    /// A version newer than this one, once one was seen.
    #[cfg(feature = "tls")]
    newer: std::sync::Mutex<Option<String>>,
}

impl App {
    pub(crate) fn new(keeper: Arc<KeeperLink>, config: Config, site: Site) -> Self {
        Self {
            keeper,
            config: RwLock::new(config),
            places: Arc::default(),
            streams: Arc::new(Semaphore::new(STREAMS)),
            closing: watch::Sender::new(()),
            site,
            #[cfg(feature = "tls")]
            listened: tokio::sync::Notify::new(),
            #[cfg(feature = "tls")]
            certs: Arc::default(),
            #[cfg(feature = "tls")]
            newer: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn config(&self) -> RwLockReadGuard<'_, Config> {
        self.config.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(feature = "tls")]
    pub(crate) fn newer(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.newer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes every connection once its present answer is out, and ends the streams.
    pub(crate) fn close_connections(&self) {
        self.closing.send_replace(());
        self.keeper.end_watches();
    }

    pub(crate) fn set_config(&self, config: Config) {
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = config;
    }
}

/// One accepted connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Peer {
    pub(crate) ip: IpAddr,
    /// Counts up, so that a confirm can prove it is newer.
    pub(crate) number: u64,
    /// It came over TLS.
    pub(crate) tls: bool,
}

/// A stream whose writes fail once nobody has taken a byte for 30 s. Reads have their own
/// clocks: the head's in hyper, the body's in the handlers.
struct Stalling<T> {
    inner: T,
    since: Option<Pin<Box<Sleep>>>,
}

impl<T> Stalling<T> {
    fn watch<R>(
        &mut self,
        context: &mut Context<'_>,
        done: Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if done.is_ready() {
            self.since = None;
            return done;
        }
        let since = self
            .since
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(STALL)));
        match since.as_mut().poll(context) {
            Poll::Ready(()) => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Stalling<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Stalling<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let done = Pin::new(&mut self.inner).poll_write(context, bytes);
        self.watch(context, done)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let done = Pin::new(&mut self.inner).poll_flush(context);
        self.watch(context, done)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let done = Pin::new(&mut self.inner).poll_shutdown(context);
        self.watch(context, done)
    }
}

/// The answer to a request that no route sees.
fn refusal(request: &Request, app: &App) -> Option<Response> {
    let header = |name| {
        let value = request.headers().get(name);
        value.and_then(|v| v.to_str().ok()).unwrap_or_default()
    };
    let config = app.config();
    let host = header(header::HOST);
    let read = matches!(*request.method(), Method::GET | Method::HEAD);
    let tls = request.extensions().get::<Peer>().is_some_and(|p| p.tls);
    if !answers_to(host, &config.names) {
        Some(StatusCode::MISDIRECTED_REQUEST.into_response())
    } else if !read && !same_origin(header(header::ORIGIN), host, config.proxied, tls) {
        Some(routes::refuse(Code::BadRequest, "origin"))
    } else if !is_text(request.uri().path()) {
        // The router would answer with words of its own.
        Some(routes::problem(Code::NotFound.into()))
    } else {
        None
    }
}

/// Whether a path is text once its escapes are read.
fn is_text(path: &str) -> bool {
    let mut parts = path.split('%');
    let mut read = parts.next().unwrap_or_default().as_bytes().to_vec();
    for part in parts {
        let escaped = part.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok());
        read.extend(escaped);
        let rest = if escaped.is_some() {
            part.get(2..)
        } else {
            None
        };
        read.extend(rest.unwrap_or(part).as_bytes());
    }
    std::str::from_utf8(&read).is_ok()
}

/// Checks that come before every route, and the headers of every answer.
async fn guard(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    // Decided before the request moves on: its body cannot be borrowed across an await.
    let refusal = refusal(&request, &app);
    let mut response = match refusal {
        Some(response) => response,
        None => next.run(request).await,
    };
    let headers = response.headers_mut();
    // Only the page's files say how long they may be kept.
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
             connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

/// The name of a `Host` header without its port.
pub(crate) fn host_name(host: &str) -> &str {
    match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or("", |p| p.0),
        None => host.split_once(':').map_or(host, |p| p.0),
    }
}

/// DNS rebinding needs a name, so any address is safe; a name must be one of ours.
fn answers_to(host: &str, names: &[HostName]) -> bool {
    let name = host_name(host);
    name.parse::<IpAddr>().is_ok()
        || name.eq_ignore_ascii_case("localhost")
        || names.iter().any(|n| n.as_str().eq_ignore_ascii_case(name))
}

/// Whether a write comes from the page itself: its scheme, name and port.
fn same_origin(origin: &str, host: &str, proxied: bool, tls: bool) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    let expected = if tls { "https" } else { "http" };
    // Behind a proxy the page may be on either.
    let scheme = scheme == expected || (proxied && scheme == "https");
    scheme && rest.eq_ignore_ascii_case(host)
}

fn router(app: Arc<App>) -> Router {
    routes::router()
        .fallback(assets::page)
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// HTTP on one connection to its end, which comes early when `closing` says so.
async fn http<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: T,
    router: Router,
    mut closing: watch::Receiver<()>,
) {
    let mut builder = Builder::new(TokioExecutor::new()).http1_only();
    builder
        .http1()
        .timer(TokioTimer::new())
        .max_buf_size(LARGEST_HEAD)
        .header_read_timeout(HEAD);
    let stream = Stalling {
        inner: stream,
        since: None,
    };
    let service = TowerToHyperService::new(router);
    let mut connection = pin!(builder.serve_connection(TokioIo::new(stream), service));
    let mut closing = pin!(closing.changed());
    let mut told = false;
    poll_fn(|context| {
        if !told && closing.as_mut().poll(context).is_ready() {
            told = true;
            connection.as_mut().graceful_shutdown();
        }
        // A connection that breaks is the other side's business.
        connection.as_mut().poll(context).map(drop)
    })
    .await;
}

#[cfg(feature = "tls")]
async fn https(
    stream: tokio::net::TcpStream,
    router: Router,
    app: Arc<App>,
    closing: watch::Receiver<()>,
) {
    let acceptor = tokio_rustls::TlsAcceptor::from(crate::tls::server_config(app.certs.clone()));
    let Ok(Ok(stream)) = tokio::time::timeout(HEAD, acceptor.accept(stream)).await else {
        return;
    };
    // The test of a certificate authority ends with the handshake.
    if stream.get_ref().1.alpn_protocol() != Some(crate::tls::ACME_PROTOCOL) {
        http(stream, router, closing).await;
    }
}

async fn connections(
    listener: tokio::net::TcpListener,
    router: Router,
    app: Arc<App>,
    accepted: Arc<AtomicUsize>,
) {
    loop {
        let Ok((stream, from)) = listener.accept().await else {
            // No descriptor left, most often; accepting again at once would spin.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let ip = from.ip().to_canonical();
        let (inside, capped, tls) = {
            let config = app.config();
            let inside = config.inside.iter().any(|n| n.contains(ip));
            let capped = !config.is_proxy(ip);
            (inside, capped, config.tls)
        };
        let Some(place) = app.places.take(ip, inside, capped) else {
            continue;
        };
        let number = accepted.fetch_add(1, Ordering::Relaxed) as u64 + 1;
        let router = router.clone().layer(Extension(Peer { ip, number, tls }));
        let app = app.clone();
        let closing = app.closing.subscribe();
        tokio::spawn(async move {
            let _place = place;
            #[cfg(feature = "tls")]
            if tls {
                return https(stream, router, app, closing).await;
            }
            drop(app);
            http(stream, router, closing).await;
        });
    }
}

/// Serves these sockets, and each set that `listens` brings in place of the one before.
async fn serve_on(
    mut listeners: Vec<TcpListener>,
    mut listens: Listens,
    app: Arc<App>,
) -> io::Result<()> {
    let router = router(app.clone());
    let accepted = Arc::new(AtomicUsize::new(0));
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let at = |l: &TcpListener| l.local_addr().ok();
    let mut open: Vec<SocketAddr> = listeners.iter().filter_map(at).collect();
    loop {
        for task in tasks.drain(..) {
            task.abort();
        }
        for listener in listeners.drain(..) {
            listener.set_nonblocking(true)?;
            let listener = tokio::net::TcpListener::from_std(listener)?;
            tasks.push(tokio::spawn(connections(
                listener,
                router.clone(),
                app.clone(),
                accepted.clone(),
            )));
        }
        let Some((listen, handles)) = listens.recv().await else {
            // The process ends with the keeper; the tasks above serve until then.
            return std::future::pending().await;
        };
        app.set_config(Config::from(&listen));
        // Who came in by an address that is shut now, as by "only through the VPN", goes too.
        if open.iter().any(|a| !listen.sockets.contains(a)) {
            app.close_connections();
        }
        open = listen.sockets;
        #[cfg(feature = "tls")]
        {
            crate::acme::prepare(&app).await?;
            // A certificate that was just chosen is not left to the next hour.
            app.listened.notify_one();
        }
        listeners = handles.into_iter().map(TcpListener::from).collect();
    }
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

/// Serves for ever on these sockets, on one thread.
#[cfg(test)]
pub(crate) fn serve(listeners: Vec<TcpListener>, app: Arc<App>) -> io::Result<()> {
    let (_keep, listens) = tokio::sync::mpsc::unbounded_channel();
    runtime()?.block_on(serve_on(listeners, listens, app))
}

/// Serves until the keeper says stop or goes away, which ends the process.
pub fn run(keeper: UnixStream, receive: Receive) -> Result<(), Code> {
    let failed = |e: io::Error| {
        eprintln!("web: {e}");
        Code::KeeperAway
    };
    let (keeper, mut listens) =
        KeeperLink::start(keeper, receive, || std::process::exit(0)).map_err(failed)?;
    let runtime = runtime().map_err(failed)?;
    runtime.block_on(async {
        let (listen, handles) = listens.recv().await.ok_or(Code::KeeperAway)?;
        let app = Arc::new(App::new(keeper, Config::from(&listen), Site::embedded()));
        #[cfg(feature = "tls")]
        {
            crate::acme::prepare(&app).await.map_err(failed)?;
            tokio::spawn(crate::acme::tend(app.clone()));
        }
        let listeners = handles.into_iter().map(TcpListener::from).collect();
        serve_on(listeners, listens, app).await.map_err(failed)
    })
}

#[cfg(test)]
mod tests;

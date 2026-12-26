//! HTTPS to others: whether a newer version is out, and the certificate authority.
#![cfg(feature = "tls")]

use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::http::{header, Request, Response};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use rustls::{ClientConfig, RootCertStore};

/// No answer of ours is longer.
const MOST: usize = 1024 * 1024;

type Failed = Box<dyn Error + Send + Sync>;

/// The public roots, carried in the program: web's folder has no certificate store.
pub(crate) fn public_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    }
}

/// An HTTPS client that trusts these roots.
fn client<B>(roots: RootCertStore) -> Option<Client<HttpsConnector<HttpConnector>, B>>
where
    B: HttpBody + Send,
    B::Data: Send,
{
    let config = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_only()
        .enable_http1()
        .build();
    Some(Client::builder(TokioExecutor::new()).build(connector))
}

/// The same answer with its body read, if that is at most `most` bytes.
async fn capped<B>(answer: Response<B>, most: usize) -> Result<Response<Body>, Failed>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<Failed>,
{
    let (parts, body) = answer.into_parts();
    let bytes = axum::body::to_bytes(Body::new(body), most).await?;
    Ok(Response::from_parts(parts, Body::from(bytes)))
}

/// The whole answer to one request: at most [`MOST`] bytes, within 30 s.
async fn whole<B>(
    asked: impl Future<Output = Result<Response<B>, impl Into<Failed>>>,
) -> Result<Response<Body>, Failed>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<Failed>,
{
    let answer = async { capped(asked.await.map_err(Into::into)?, MOST).await };
    tokio::time::timeout(Duration::from_secs(30), answer).await?
}

/// The client that `instant-acme` talks through, so that it needs none of its own.
pub(crate) struct Acme(Client<HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>);

impl Acme {
    pub(crate) fn new(roots: RootCertStore) -> Option<Self> {
        client(roots).map(Self)
    }
}

impl HttpClient for Acme {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let asked = self.0.request(request);
        Box::pin(async move {
            let answer = whole(asked).await.map_err(instant_acme::Error::Other)?;
            Ok(BytesResponse::from(answer))
        })
    }
}

/// What stands at an address.
async fn get(url: &str) -> Option<Vec<u8>> {
    let client = client::<Body>(public_roots())?;
    let request = Request::get(url)
        .header(header::USER_AGENT, "update-check")
        .body(Body::empty())
        .ok()?;
    let response = whole(client.request(request)).await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let bytes = axum::body::to_bytes(response.into_body(), MOST).await;
    Some(bytes.ok()?.into())
}

/// Where an answer of this status sends us; only an `https:` address is followed.
fn redirect(status: u16, location: Option<&str>) -> Result<Option<&str>, String> {
    match (status, location) {
        (200, _) => Ok(None),
        (301 | 302 | 303 | 307 | 308, Some(to)) if to.starts_with("https://") => Ok(Some(to)),
        (301 | 302 | 303 | 307 | 308, _) => Err("the server sends to no https address".to_owned()),
        _ => Err(format!("the server answered {status}")),
    }
}

/// The answer to a request, once no redirect is left.
pub(crate) async fn open(url: &str) -> Result<Response<Body>, String> {
    let client = client::<Body>(public_roots()).ok_or("TLS cannot be set up")?;
    let mut url = url.to_owned();
    for _ in 0..5 {
        if !url.starts_with("https://") {
            return Err(format!("{url} is not an https address"));
        }
        let request = Request::get(&url)
            .header(header::USER_AGENT, "download")
            .body(Body::empty())
            .map_err(|e| e.to_string())?;
        let answer = client.request(request).await.map_err(|e| e.to_string())?;
        let to = answer.headers().get(header::LOCATION);
        let to = to.and_then(|to| to.to_str().ok());
        match redirect(answer.status().as_u16(), to)? {
            Some(to) => url = to.to_owned(),
            None => return Ok(answer.map(Body::new)),
        }
    }
    Err("too many redirects".to_owned())
}

async fn follow(url: &str, most: usize) -> Result<Vec<u8>, String> {
    let answer = capped(open(url).await?, most).await;
    let answer = answer.map_err(|e| e.to_string())?;
    let bytes = axum::body::to_bytes(answer.into_body(), most).await;
    bytes.map(Into::into).map_err(|e| e.to_string())
}

/// One file over HTTPS, redirects followed, at most `most` bytes: for a program of its own,
/// outside the runtime of web.
pub fn download(url: &str, most: usize) -> Result<Vec<u8>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| e.to_string())?;
    // The timer is made inside the runtime, which it needs.
    runtime.block_on(async {
        let whole = tokio::time::timeout(Duration::from_secs(300), follow(url, most));
        whole.await.map_err(|_| "it took too long".to_owned())?
    })
}

/// `x.y.z` of a version, without what follows a dash.
fn numbers(version: &str) -> Option<[u64; 3]> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let mut parts = version.split('.').map(|p| p.parse().ok());
    let numbers = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(numbers)
}

/// The version of a release's tag, if it is a later one than `this`.
fn newer(tag: &str, this: &str) -> Option<String> {
    let found = numbers(tag)?;
    (found > numbers(this)?).then(|| found.map(|n| n.to_string()).join("."))
}

/// Asks for the latest release; none if there is nothing newer or nobody answers.
pub(crate) async fn newer_version() -> Option<String> {
    let url = "https://api.github.com/repos/suquant/wgrest/releases/latest";
    let release: serde_json::Value = serde_json::from_slice(&get(url).await?).ok()?;
    newer(
        release.get("tag_name")?.as_str()?,
        env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{capped, download, newer, redirect, Body, Response};

    #[test]
    fn a_download_is_https_at_every_step() {
        let said = download("http://127.0.0.1:1/release.json", 10).unwrap_err();
        assert!(said.contains("https"), "{said}");
        assert_eq!(redirect(200, None), Ok(None));
        for status in [301, 302, 303, 307, 308] {
            let to = Some("https://example.org/a");
            assert_eq!(redirect(status, to), Ok(to), "{status}");
        }
        for to in [None, Some("http://example.org/a"), Some("/a")] {
            assert!(redirect(302, to).is_err(), "{to:?}");
        }
        assert!(redirect(404, None).is_err());
    }

    #[test]
    fn a_longer_answer_than_allowed_is_refused() {
        let runtime = tokio::runtime::Builder::new_current_thread().build();
        let asked = |most| capped(Response::new(Body::from("12345")), most);
        let runtime = runtime.unwrap();
        assert!(runtime.block_on(asked(5)).is_ok());
        assert!(runtime.block_on(asked(4)).is_err());
    }

    #[test]
    fn only_a_later_release_is_newer() {
        assert_eq!(newer("v3.1.0", "3.0.0").as_deref(), Some("3.1.0"));
        assert_eq!(newer("3.0.10", "3.0.9").as_deref(), Some("3.0.10"));
        for tag in ["v3.0.0", "2.9.9", "v3.1.0-rc.1", "3.1", "latest"] {
            assert_eq!(newer(tag, "3.0.0"), None, "{tag}");
        }
    }
}

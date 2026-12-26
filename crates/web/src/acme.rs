//! Let's Encrypt by TLS-ALPN-01 on the dashboard's port, and the care of the certificate.
#![cfg(feature = "tls")]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::Request;
use axum::response::Response;
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Error, Identifier, NewAccount, NewOrder, Order,
    OrderStatus, RetryPolicy,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use rustls::RootCertStore;
use serde::Deserialize;

use wgrest_core::code::Code;
use wgrest_core::model::{Certificate, Change, Etag, HostName, SettingsEdit};
use wgrest_core::wire::{Do, Job, Via, WebReport};

use crate::fetch;
use crate::routes::problem;
use crate::server::App;
use crate::session::{body, Caller};
use crate::tls::{self, Certs};

/// The certificate authority that is asked.
pub(crate) struct Authority {
    pub(crate) directory: String,
    pub(crate) roots: RootCertStore,
    /// How long one order may take.
    pub(crate) within: Duration,
}

impl Authority {
    pub(crate) fn lets_encrypt() -> Self {
        Self {
            directory: instant_acme::LetsEncrypt::Production.url().to_owned(),
            roots: fetch::public_roots(),
            within: Duration::from_secs(180),
        }
    }
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs())
}

/// Why no certificate came, as the API says it.
fn code_of(problem: Option<&instant_acme::Problem>) -> Code {
    let kind = problem
        .and_then(|p| p.r#type.as_deref())
        .unwrap_or_default();
    match kind.rsplit(':').next().unwrap_or_default() {
        "rateLimited" => Code::CertificateLimit,
        "connection" | "tls" => Code::CertificatePort,
        "" => Code::NotReady,
        _ => Code::CertificateName,
    }
}

fn failed(error: Error) -> Code {
    eprintln!("certificate: {error}");
    match error {
        Error::Api(problem) => code_of(Some(&problem)),
        _ => Code::NotReady,
    }
}

async fn account(authority: &Authority, certs: &Certs) -> Result<Account, Code> {
    let client = fetch::Acme::new(authority.roots.clone());
    let client = client.ok_or(Code::NotReady)?;
    let builder = Account::builder_with_http(Box::new(client));
    let path = certs.folder.join("account.json");
    let kept = std::fs::read(&path).ok();
    let kept: Option<AccountCredentials> = kept.and_then(|k| serde_json::from_slice(&k).ok());
    if let Some(credentials) = kept {
        return builder.from_credentials(credentials).await.map_err(failed);
    }
    let new = NewAccount {
        contact: &[],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, credentials) = builder
        .create(&new, authority.directory.clone(), None)
        .await
        .map_err(failed)?;
    if let Ok(text) = serde_json::to_string(&credentials) {
        if let Err(e) = tls::keep(&path, &text) {
            eprintln!("certificate: {e}");
        }
    }
    Ok(account)
}

/// The certificate that answers the authority's test of `name`.
fn test_certificate(name: &HostName, digest: &[u8]) -> Option<Arc<CertifiedKey>> {
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).ok()?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
    let key = rcgen::KeyPair::generate().ok()?;
    let certificate = params.self_signed(&key).ok()?;
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
    // `from_der` would refuse the critical extension that is the point of this certificate.
    let key = tls::provider().key_provider.load_private_key(key).ok()?;
    let chain = vec![certificate.der().clone()];
    Some(Arc::new(CertifiedKey::new(chain, key)))
}

/// Passes the authority's test for every name of the order.
async fn prove(order: &mut Order, certs: &Certs, name: &HostName) -> Result<(), Code> {
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization.map_err(failed)?;
        if authorization.status == instant_acme::AuthorizationStatus::Valid {
            continue;
        }
        let challenge = authorization.challenge(ChallengeType::TlsAlpn01);
        let mut challenge = challenge.ok_or(Code::CertificateName)?;
        let digest = challenge.key_authorization().digest();
        let test = test_certificate(name, digest.as_ref()).ok_or(Code::NotReady)?;
        certs.test_with(Some(test));
        challenge.set_ready().await.map_err(failed)?;
    }
    let status = order.poll_ready(&RetryPolicy::default()).await;
    if matches!(status, Ok(OrderStatus::Ready)) {
        return Ok(());
    }
    // The reason stands at the test that failed.
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization.map_err(failed)?;
        authorization.refresh().await.map_err(failed)?;
        if let Some(why) = authorization
            .challenges
            .iter()
            .find_map(|c| c.error.as_ref())
        {
            eprintln!("certificate: {why}");
            return Err(code_of(Some(why)));
        }
    }
    Err(status.err().map_or(Code::CertificateName, failed))
}

async fn ordered(authority: &Authority, certs: &Certs, name: &HostName) -> Result<String, Code> {
    let account = account(authority, certs).await?;
    let ip = name.as_str().parse().ok();
    let identifiers = [match ip {
        Some(ip) => Identifier::Ip(ip),
        None => Identifier::Dns(name.to_string()),
    }];
    let mut order = NewOrder::new(&identifiers);
    // A certificate for a bare address lives only days.
    if ip.is_some() {
        order = order.profile("shortlived");
    }
    let mut order = account.new_order(&order).await.map_err(failed)?;
    prove(&mut order, certs, name).await?;
    let mut params =
        rcgen::CertificateParams::new(vec![name.to_string()]).map_err(|_| Code::NotReady)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key = rcgen::KeyPair::generate().map_err(|_| Code::NotReady)?;
    let request = params.serialize_request(&key).map_err(|_| Code::NotReady)?;
    order.finalize_csr(request.der()).await.map_err(failed)?;
    let chain = order.poll_certificate(&RetryPolicy::default()).await;
    let chain = chain.map_err(failed)?;
    let text = key.serialize_pem() + &chain;
    tls::from_pem(&text).map_err(|_| Code::NotReady)?;
    Ok(text)
}

fn file_of(certs: &Certs, name: &HostName) -> std::path::PathBuf {
    certs.folder.join(format!("le-{name}.pem"))
}

/// Gets a new certificate for `name` into web's folder, and serves it if that is the mode.
pub(crate) async fn obtain(
    authority: &Authority,
    app: &Arc<App>,
    name: &HostName,
) -> Result<(), Code> {
    let certs = &app.certs;
    let _one = certs.ordering.lock().await;
    let ordered = ordered(authority, certs, name);
    // An authority that says nothing must not keep the next order waiting for ever.
    let ordered = tokio::time::timeout(authority.within, ordered).await;
    certs.test_with(None);
    let text = ordered.map_err(|_| Code::NotReady)??;
    tls::keep(&file_of(certs, name), &text).map_err(|_| Code::DiskFull)?;
    prepare(app).await.map_err(|_| Code::NotReady)
}

/// Tells the keeper which certificate is served, whether a newer version was seen and how far a
/// download is.
pub(crate) async fn report(app: &App, download: Option<Job>) {
    let via = Via {
        ip: None,
        https: false,
        connection: 0,
        host: None,
    };
    let report = WebReport {
        certificate: app.certs.served().map(|s| s.state),
        newer_version: app.newer().clone(),
        download,
    };
    app.keeper.ask(via, None, Do::WebReport(report)).await;
}

/// Puts the certificate of the present mode in place. Without one from Let's Encrypt yet, the
/// server's own answers meanwhile.
pub(crate) async fn prepare(app: &Arc<App>) -> std::io::Result<()> {
    let (certificate, names, tls) = {
        let config = app.config();
        (config.certificate.clone(), config.names.clone(), config.tls)
    };
    if !tls {
        app.certs.serve(None);
        return Ok(());
    }
    let kept = match &certificate {
        Some(Certificate::LetsEncrypt(name)) => std::fs::read_to_string(file_of(&app.certs, name))
            .ok()
            .and_then(|text| tls::from_pem(&text).ok()),
        _ => None,
    };
    let served = match kept {
        Some(served) => served,
        None => tls::own(&app.certs.folder, &names)?,
    };
    app.certs.serve(Some(served));
    let app = app.clone();
    // The keeper answers when it has time; the sockets need not wait for that.
    tokio::spawn(async move { report(&app, None).await });
    Ok(())
}

/// Renews the certificate from Let's Encrypt when it is due. A failed try keeps the old one.
pub(crate) async fn renew(authority: &Authority, app: &Arc<App>, now: u64) -> Result<(), Code> {
    let name = match &app.config().certificate {
        Some(Certificate::LetsEncrypt(name)) => name.clone(),
        _ => return Ok(()),
    };
    let kept = std::fs::read_to_string(file_of(&app.certs, &name)).ok();
    let kept = kept.and_then(|text| tls::from_pem(&text).ok());
    if kept.is_some_and(|kept| !tls::due(&kept, now)) {
        return Ok(());
    }
    obtain(authority, app, &name).await
}

/// Looks every hour, and after each new `listen`, at the certificate, and once a day for a newer
/// version if that is on.
pub(crate) async fn tend(app: Arc<App>) {
    let hour = Duration::from_secs(3600);
    // After a failure the next try waits twice as long, up to a day.
    let (mut wait, mut looked) = (1_u32, 0);
    let mut skip = 0_u32;
    loop {
        // The sockets come first.
        tokio::time::sleep(Duration::from_secs(5)).await;
        if skip == 0 {
            match renew(&Authority::lets_encrypt(), &app, now()).await {
                Ok(()) => wait = 1,
                Err(_) => (skip, wait) = (wait, (wait * 2).min(24)),
            }
        }
        skip = skip.saturating_sub(1);
        if app.config().security_notice && now() >= looked + 86_400 {
            looked = now();
            let newer = fetch::newer_version().await;
            *app.newer() = newer;
            report(&app, None).await;
        }
        if tokio::time::timeout(hour, app.listened.notified())
            .await
            .is_ok()
        {
            skip = 0;
        }
    }
}

/// The body of `POST /certificate`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateFor {
    name: Option<HostName>,
    address: Option<HostName>,
}

/// Gets the certificate first and only then changes the setting, so that the one who clicked
/// is told why it did not work.
pub(crate) async fn route(caller: Caller, request: Request) -> Response {
    let asked = async {
        caller.logged()?;
        let body: CertificateFor = body(request).await?;
        let name = match (body.name, body.address) {
            (Some(name), None) | (None, Some(name)) => name,
            _ => return Err(problem(Code::BadRequest.into())),
        };
        // The authority asks on port 443 and nowhere else.
        let reachable = {
            let config = caller.app.config();
            config.tls && config.ports.contains(&443)
        };
        if !reachable {
            return Err(problem(Code::CertificatePort.into()));
        }
        caller.known().await?;
        let authority = Authority::lets_encrypt();
        let got = obtain(&authority, &caller.app, &name).await;
        got.map_err(|code| problem(code.into()))?;
        Ok(name)
    };
    match asked.await {
        Ok(name) => {
            let edit = SettingsEdit {
                certificate: Some(Certificate::LetsEncrypt(name)),
                ..SettingsEdit::default()
            };
            let etag = Etag::Any;
            caller.change(Change::EditSettings { etag, edit }).await
        }
        Err(refused) => refused,
    }
}

#[cfg(test)]
mod tests;

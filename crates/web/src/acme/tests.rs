//! Against a local test authority (Pebble), which `tests/http/run.sh` starts: it asks on port
//! 5001, and says where it is and which root it has in two variables.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

use super::*;
use crate::assets::Site;
use crate::keeper_link::KeeperLink;
use crate::server::{serve, Config};

fn authority() -> Authority {
    let directory = std::env::var("ACME_TEST_DIRECTORY").unwrap();
    let root = std::env::var("ACME_TEST_ROOT").unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(root).unwrap())
        .unwrap();
    Authority {
        directory,
        roots,
        within: Duration::from_secs(60),
    }
}

/// A server that keeps its certificates in a folder of its own, and the keeper's end of it.
fn app(name: &str, config: Config) -> (Arc<App>, std::os::unix::net::UnixStream) {
    let folder = std::env::temp_dir().join(format!("web-{name}-{}", std::process::id()));
    let (web, keeper) = std::os::unix::net::UnixStream::pair().unwrap();
    let receive: crate::server::Receive = |mut stream, bytes| Ok((stream.read(bytes)?, Vec::new()));
    let (link, _listens) = KeeperLink::start(web, receive, || {}).unwrap();
    let mut app = App::new(link, config, Site::new(&[], "[]"));
    app.certs = Arc::new(Certs::in_folder(folder));
    (Arc::new(app), keeper)
}

fn run<T>(work: impl std::future::Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build();
    runtime.unwrap().block_on(work)
}

fn config(address: &str) -> Config {
    Config {
        tls: true,
        certificate: Some(Certificate::LetsEncrypt(address.parse().unwrap())),
        ..Config::default()
    }
}

#[test]
#[ignore = "needs a test certificate authority: tests/http/run.sh starts one"]
fn a_certificate_is_issued_and_renewed_and_a_failure_keeps_the_old_one() {
    let (app, _keeper) = app("acme", config("127.0.0.1"));
    let listener = TcpListener::bind("127.0.0.1:5001").unwrap();
    let serving = app.clone();
    std::thread::spawn(move || serve(vec![listener], serving));

    let authority = authority();
    let served = || app.certs.served().map(|s| s.state);
    run(async {
        assert_eq!(renew(&authority, &app, now()).await, Ok(()));
        let first = served().unwrap();
        assert!(first.until > now(), "{first:?}");
        assert_eq!(renew(&authority, &app, now()).await, Ok(()));
        assert_eq!(served().unwrap(), first, "it was not due yet");
        assert_eq!(renew(&authority, &app, first.until).await, Ok(()));
        let second = served().unwrap();
        assert_ne!(second.fingerprint, first.fingerprint);

        // Asked for by hand, while the mode is already this one: no `listen` follows.
        let address = "127.0.0.1".parse().unwrap();
        obtain(&authority, &app, &address).await.unwrap();
        let third = served().unwrap();
        assert_ne!(third.fingerprint, second.fingerprint);

        // The mode has changed by the time the certificate comes: it is not served.
        let own = Config {
            certificate: Some(Certificate::Own),
            tls: true,
            ..Config::default()
        };
        app.set_config(own);
        prepare(&app).await.unwrap();
        let own = served().unwrap();
        obtain(&authority, &app, &address).await.unwrap();
        assert_eq!(served().unwrap(), own);
        app.set_config(config("127.0.0.1"));
        prepare(&app).await.unwrap();
        let last = served().unwrap();

        // Nothing answers the authority at this address.
        app.set_config(config("127.0.0.2"));
        let failed = renew(&authority, &app, now()).await;
        // Which code it is depends on the authority's words; `why_no_certificate_came` has them.
        assert!(failed.is_err_and(|code| code != Code::NotReady));
        assert_eq!(served().unwrap(), last);
    });
    std::fs::remove_dir_all(&app.certs.folder).unwrap();
}

#[test]
fn an_authority_that_says_nothing_is_given_up() {
    let (app, _keeper) = app("silent", config("192.0.2.7"));
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let authority = Authority {
        directory: format!("https://{}/dir", silent.local_addr().unwrap()),
        roots: RootCertStore::empty(),
        within: Duration::from_millis(300),
    };
    let asked = async {
        let name = "192.0.2.7".parse().unwrap();
        let asked = obtain(&authority, &app, &name);
        tokio::time::timeout(Duration::from_secs(5), asked).await
    };
    assert_eq!(run(asked), Ok(Err(Code::NotReady)));
}

#[test]
fn a_new_way_to_serve_does_not_forget_the_newer_version() {
    let own = Config {
        certificate: Some(Certificate::Own),
        tls: true,
        ..Config::default()
    };
    let (app, keeper) = app("newer", own);
    *app.newer() = Some("3.9.0".to_owned());
    run(async {
        prepare(&app).await.unwrap();
        // The report is a task of its own.
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    std::fs::remove_dir_all(&app.certs.folder).unwrap();
    let mut line = String::new();
    BufReader::new(keeper).read_line(&mut line).unwrap();
    assert!(line.contains(r#""newer_version":"3.9.0""#), "{line}");
}

#[test]
fn why_no_certificate_came() {
    let problem = |kind: &str| {
        let text = format!(r#"{{"type":"urn:ietf:params:acme:error:{kind}"}}"#);
        code_of(Some(&serde_json::from_str(&text).unwrap()))
    };
    assert_eq!(problem("rateLimited"), Code::CertificateLimit);
    assert_eq!(problem("connection"), Code::CertificatePort);
    assert_eq!(problem("unauthorized"), Code::CertificateName);
    assert_eq!(problem("dns"), Code::CertificateName);
    assert_eq!(code_of(None), Code::NotReady);
}

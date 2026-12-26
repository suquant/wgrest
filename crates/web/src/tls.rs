//! The served certificate: the server's own, or one from Let's Encrypt, and the one that
//! answers a certificate authority's test.
#![cfg(feature = "tls")]

use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;

use wgrest_core::model::HostName;
use wgrest_core::wire::CertificateState;

/// The protocol name of a TLS-ALPN-01 test.
pub(crate) const ACME_PROTOCOL: &[u8] = b"acme-tls/1";

/// The one crypto library of the project.
// rustls calls it deprecated for having no post-quantum key exchange; the one that has it is a
// second crypto library, which this build does not take.
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A certificate with its key, ready to serve.
#[derive(Clone, Debug)]
pub(crate) struct Served {
    pub(crate) key: Arc<CertifiedKey>,
    pub(crate) state: CertificateState,
    /// Unix time it begins.
    pub(crate) born: u64,
}

/// What is served now.
#[derive(Debug)]
pub(crate) struct Certs {
    /// Web's folder for certificates.
    pub(crate) folder: PathBuf,
    serving: RwLock<Option<Served>>,
    challenge: RwLock<Option<Arc<CertifiedKey>>>,
    /// One order at a time: there is one place for its test certificate.
    pub(crate) ordering: tokio::sync::Mutex<()>,
}

impl Default for Certs {
    fn default() -> Self {
        Self::in_folder(PathBuf::from("tls"))
    }
}

impl Certs {
    pub(crate) fn in_folder(folder: PathBuf) -> Self {
        Self {
            folder,
            serving: RwLock::default(),
            challenge: RwLock::default(),
            ordering: tokio::sync::Mutex::default(),
        }
    }

    pub(crate) fn served(&self) -> Option<Served> {
        let serving = self.serving.read();
        serving.unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn serve(&self, served: Option<Served>) {
        let serving = self.serving.write();
        *serving.unwrap_or_else(PoisonError::into_inner) = served;
    }

    pub(crate) fn test_with(&self, key: Option<Arc<CertifiedKey>>) {
        let challenge = self.challenge.write();
        *challenge.unwrap_or_else(PoisonError::into_inner) = key;
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let mut protocols = hello.alpn().into_iter().flatten();
        if protocols.any(|p| p == ACME_PROTOCOL) {
            let challenge = self.challenge.read();
            return challenge.unwrap_or_else(PoisonError::into_inner).clone();
        }
        self.served().map(|s| s.key)
    }
}

pub(crate) fn server_config(certs: Arc<Certs>) -> Arc<ServerConfig> {
    let builder =
        ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions();
    let mut config = match builder {
        Ok(builder) => builder.with_no_client_auth().with_cert_resolver(certs),
        // The provider is fixed and has both versions; the tests run through here.
        #[allow(clippy::unreachable)]
        Err(_) => unreachable!("ring without TLS 1.3"),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_PROTOCOL.to_vec()];
    Arc::new(config)
}

fn invalid(what: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// SHA-256 as browsers show it.
pub(crate) fn fingerprint(der: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let pairs: Vec<String> = digest.as_ref().iter().map(|b| format!("{b:02X}")).collect();
    pairs.join(":")
}

/// One DER element: its tag, what is in it, and what follows.
fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut length = usize::from(first);
    if first >= 0x80 {
        let count = usize::from(first & 0x7f);
        let (bytes, after) = (rest.get(..count)?, rest.get(count..)?);
        if count > 3 {
            return None;
        }
        length = bytes.iter().fold(0, |n, b| n << 8 | usize::from(*b));
        rest = after;
    }
    Some((tag, rest.get(..length)?, rest.get(length..)?))
}

/// Unix time of a UTCTime or GeneralizedTime.
fn time(tag: u8, text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<u64>().ok();
    let (year, rest) = match tag {
        0x17 => {
            let year = number(0, 2)?;
            (year + if year < 50 { 2000 } else { 1900 }, 2)
        }
        0x18 => (number(0, 4)?, 4),
        _ => return None,
    };
    let two = |at: usize| number(rest + at, rest + at + 2);
    let (month, day) = (two(0)?, two(2)?);
    // Days since 1970 of a date of the Gregorian calendar, counted from March.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + day;
    let days = days.checked_sub(719_469)?;
    Some(days * 86_400 + two(4)? * 3600 + two(6)? * 60 + two(8)?)
}

/// From when to when a certificate holds.
fn validity(der: &[u8]) -> Option<(u64, u64)> {
    let (_, certificate, _) = element(der)?;
    let (_, mut body, _) = element(certificate)?;
    let (tag, _, rest) = element(body)?;
    // The version, where there is one, comes before the serial number.
    if tag == 0xa0 {
        body = rest;
    }
    for _ in ["serial", "algorithm", "issuer"] {
        body = element(body)?.2;
    }
    let (_, validity, _) = element(body)?;
    let (from_tag, from, rest) = element(validity)?;
    let (to_tag, to, _) = element(rest)?;
    Some((time(from_tag, from)?, time(to_tag, to)?))
}

/// A certificate from one text with its key and chain.
pub(crate) fn from_pem(text: &str) -> io::Result<Served> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(text.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(invalid)?;
    let key = PrivateKeyDer::from_pem_slice(text.as_bytes()).map_err(invalid)?;
    let leaf = chain.first().ok_or_else(|| invalid("no certificate"))?;
    let (born, until) = validity(leaf).ok_or_else(|| invalid("no validity"))?;
    let state = CertificateState {
        fingerprint: fingerprint(leaf),
        until,
    };
    let key = CertifiedKey::from_der(chain, key, &provider()).map_err(invalid)?;
    Ok(Served {
        key: Arc::new(key),
        state,
        born,
    })
}

/// Renewal comes at half the lifetime.
pub(crate) fn due(served: &Served, now: u64) -> bool {
    now >= served.born + served.state.until.saturating_sub(served.born) / 2
}

/// Writes a key where only web reads it, whole or not at all.
pub(crate) fn keep(path: &Path, text: &str) -> io::Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let part = path.with_extension("part");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&part)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(part, path)
}

/// The server's own certificate, made once: its fingerprint is what people compare.
/// It is made before the address is known and not again when it is set, or the fingerprint that
/// was printed and accepted would change. So it may name `localhost` only: a browser warns about
/// a certificate of its own under any name, and a script pins the key, which skips the name.
pub(crate) fn own(folder: &Path, names: &[HostName]) -> io::Result<Served> {
    let path = folder.join("own.pem");
    if let Ok(served) = std::fs::read_to_string(&path).and_then(|t| from_pem(&t)) {
        return Ok(served);
    }
    let mut names: Vec<String> = names.iter().map(ToString::to_string).collect();
    if names.is_empty() {
        names.push("localhost".to_owned());
    }
    let mut params = rcgen::CertificateParams::new(names.clone()).map_err(invalid)?;
    let mut subject = rcgen::DistinguishedName::new();
    if let Some(name) = names.first() {
        subject.push(rcgen::DnType::CommonName, name.as_str());
    }
    params.distinguished_name = subject;
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().map_err(invalid)?;
    let certificate = params.self_signed(&key).map_err(invalid)?;
    let text = key.serialize_pem() + &certificate.pem();
    let served = from_pem(&text)?;
    // Without the folder the server still answers, with another certificate after a restart.
    if let Err(e) = keep(&path, &text) {
        eprintln!("certificate: {e}");
    }
    Ok(served)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_time_of_a_certificate_is_unix_time() {
        assert_eq!(time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(time(0x17, b"261225120000Z"), Some(1_798_200_000));
        assert_eq!(time(0x18, b"20000229000001Z"), Some(951_782_401));
        assert_eq!(time(0x17, b"junk"), None);
    }

    #[test]
    fn the_own_certificate_is_made_once_and_renewal_is_at_half_time() {
        let folder = std::env::temp_dir().join(format!("web-own-{}", std::process::id()));
        let names = ["192.0.2.7".parse().unwrap()];
        let first = own(&folder, &names).unwrap();
        let again = own(&folder, &names).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(first.state, again.state);
        assert_eq!(first.state.fingerprint.len(), 32 * 3 - 1);
        assert!(first.state.until > 4_000_000_000);
        let served = Served {
            born: 100,
            state: CertificateState {
                until: 200,
                ..first.state
            },
            ..first
        };
        assert!(!due(&served, 149) && due(&served, 150));
    }
}

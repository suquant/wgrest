//! Sealing a bundle into a backup, opening one, and its revision.
//!
//! A backup is the bundle's JSON under ChaCha20-Poly1305, with a key that PBKDF2 makes from
//! the passphrase, in a small JSON envelope.

use std::num::NonZeroU32;

use ring::{aead, pbkdf2};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::code::Code;
use crate::model::{hex, Bundle, Refusal, Revision, Secret};

/// Rounds of a backup that is made now.
const ROUNDS: u32 = 600_000;
/// The envelope's version.
const SEALED: u64 = 1;

#[derive(Serialize, Deserialize)]
struct Envelope {
    wgrest_backup: u64,
    kdf: String,
    rounds: u32,
    salt: String,
    nonce: String,
    data: String,
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| char::from(b).to_digit(16);
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(|[a, b]| u8::try_from(digit(*a)? << 4 | digit(*b)?).ok());
    bytes.collect::<Option<_>>().filter(|_| rest.is_empty())
}

/// What the envelope says in clear is part of what is sealed.
fn aad(rounds: u32) -> aead::Aad<Vec<u8>> {
    aead::Aad::from(format!("wgrest_backup:{SEALED}:{rounds}").into_bytes())
}

fn key(passphrase: &Secret, salt: &[u8], rounds: u32) -> Result<aead::LessSafeKey, Code> {
    let rounds = NonZeroU32::new(rounds).ok_or(Code::BackupDamaged)?;
    let mut bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        rounds,
        salt,
        passphrase.expose().as_bytes(),
        &mut bytes,
    );
    let key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &bytes);
    bytes.zeroize();
    Ok(aead::LessSafeKey::new(
        key.map_err(|_| Code::BackupDamaged)?,
    ))
}

fn open_sealed(envelope: serde_json::Value, passphrase: Option<&Secret>) -> Result<Vec<u8>, Code> {
    let damaged = Code::BackupDamaged;
    match envelope.get("wgrest_backup").and_then(|v| v.as_u64()) {
        Some(SEALED) => {}
        Some(newer) if newer > SEALED => return Err(Code::BackupNewer),
        _ => return Err(damaged),
    }
    let envelope: Envelope = serde_json::from_value(envelope).map_err(|_| damaged)?;
    // Bounded, or a file from a stranger could keep the server busy for hours.
    if envelope.kdf != "pbkdf2-sha256" || !(ROUNDS..=10 * ROUNDS).contains(&envelope.rounds) {
        return Err(damaged);
    }
    let salt = unhex(&envelope.salt).ok_or(damaged)?;
    let nonce = unhex(&envelope.nonce).ok_or(damaged)?;
    let nonce = aead::Nonce::try_assume_unique_for_key(&nonce).map_err(|_| damaged)?;
    let mut data = unhex(&envelope.data).ok_or(damaged)?;
    let key = key(
        passphrase.ok_or(Code::BackupPassphrase)?,
        &salt,
        envelope.rounds,
    )?;
    let length = key
        .open_in_place(nonce, aad(envelope.rounds), &mut data)
        .map_err(|_| Code::BackupPassphrase)?
        .len();
    data.truncate(length);
    Ok(data)
}

fn read(json: &[u8]) -> Result<Bundle, Code> {
    let value: serde_json::Value = serde_json::from_slice(json).map_err(|_| Code::BackupDamaged)?;
    let format = value.get("format").and_then(|v| v.as_u64());
    if format.is_some_and(|f| f > u64::from(Bundle::FORMAT)) {
        return Err(Code::BackupNewer);
    }
    // Any name but those of a bundle fails here.
    serde_json::from_value(value).map_err(|_| Code::BackupDamaged)
}

impl Bundle {
    /// The bundle encrypted with a passphrase; `random` gives salt and nonce.
    pub fn seal(&self, passphrase: &Secret, random: [u8; 28]) -> Result<Secret, Refusal> {
        if passphrase.expose().chars().count() < 12 {
            return Err(Code::PasswordShort.into());
        }
        let (salt, nonce) = random.split_at(16);
        let mut data = serde_json::to_vec(self).map_err(|_| Code::BackupDamaged)?;
        let unique =
            aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| Code::BackupDamaged)?;
        key(passphrase, salt, ROUNDS)?
            .seal_in_place_append_tag(unique, aad(ROUNDS), &mut data)
            .map_err(|_| Code::TooLarge)?;
        let envelope = Envelope {
            wgrest_backup: SEALED,
            kdf: "pbkdf2-sha256".to_owned(),
            rounds: ROUNDS,
            salt: hex(salt),
            nonce: hex(nonce),
            data: hex(&data),
        };
        let text = serde_json::to_string(&envelope).map_err(|_| Code::BackupDamaged)?;
        Ok(Secret::new(text))
    }

    /// Opens a backup, sealed or plain.
    pub fn open(text: &Secret, passphrase: Option<&Secret>) -> Result<Bundle, Refusal> {
        let value: serde_json::Value =
            serde_json::from_slice(text.expose().as_bytes()).map_err(|_| Code::BackupDamaged)?;
        if value.get("wgrest_backup").is_none() {
            return Ok(read(text.expose().as_bytes())?);
        }
        let mut plain = open_sealed(value, passphrase)?;
        let bundle = read(&plain);
        plain.zeroize();
        Ok(bundle?)
    }

    /// The first 16 hex digits of SHA-256 over the files: equal state, equal revision.
    pub fn revision(&self) -> Revision {
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        for (name, text) in &self.files {
            // The lengths keep one file's end apart from the next one's name.
            for part in [name.to_string().as_str(), text.expose()] {
                context.update(&(part.len() as u64).to_be_bytes());
                context.update(part.as_bytes());
            }
        }
        let mut out = [0u8; 8];
        for (slot, byte) in out.iter_mut().zip(context.finish().as_ref()) {
            *slot = *byte;
        }
        Revision(out)
    }
}

#[cfg(test)]
mod tests;

//! Passwords and two-step codes.

use std::num::NonZeroU32;

use ring::{hmac, pbkdf2};

use wgrest_core::code::Code;
use wgrest_core::model::{PasswordHash, Refusal, Secret, TwoStep};
use wgrest_core::tunnel::Now;

use super::{digest, Logins, ROUNDS};

/// The fewest characters of a password.
const PASSWORD_CHARS: usize = 12;
/// The most bytes of a name, a password or a code.
pub(super) const TEXT_BYTES: usize = 1024;

impl Logins {
    /// Takes a two-step code, once: this time step and the ones before it are used up.
    pub fn code(&mut self, secret: &TwoStep, code: &Secret, now: Now) -> Result<(), Refusal> {
        let wrong = || Refusal::from(Code::CodeWrong);
        let text = code.expose();
        if text.len() != 6 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(wrong());
        }
        let typed: u32 = text.parse().map_err(|_| wrong())?;
        let step = now.wall / 30;
        let whose = digest(&Secret::new(secret.as_str().to_owned()));
        let near = step.saturating_sub(1)..=step + 1;
        // An older step is over anyway, and one far ahead was taken by a clock that was wrong
        // and has been set back.
        self.kept.used.retain(|_, last| near.contains(last));
        let last = self.kept.used.get(&whose).copied();
        let found = near
            .filter(|s| last.is_none_or(|last| *s > last))
            .find(|s| totp_at(secret, *s) == Some(typed))
            .ok_or_else(wrong)?;
        self.kept.used.insert(whose, found);
        Ok(())
    }
}

/// RFC 6238 as the authenticator apps have it: SHA-1, 30 s, 6 digits.
pub(super) fn totp_at(secret: &TwoStep, step: u64) -> Option<u32> {
    // Base32 of RFC 4648; `TwoStep` holds no other letter.
    let mut key = Vec::new();
    let (mut bits, mut have) = (0u32, 0);
    for letter in secret.as_str().bytes() {
        let value = match letter {
            b'A'..=b'Z' => letter - b'A',
            _ => letter.wrapping_sub(b'2') + 26,
        };
        bits = (bits << 5 | u32::from(value)) & 0xfff;
        have += 5;
        if have >= 8 {
            have -= 8;
            key.push((bits >> have) as u8);
        }
    }
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    let at = usize::from(tag.last()? & 0x0f);
    let four: [u8; 4] = tag.get(at..at + 4)?.try_into().ok()?;
    Some((u32::from_be_bytes(four) & 0x7fff_ffff) % 1_000_000)
}

pub(super) fn derive(password: &Secret, salt: [u8; 16], rounds: u32) -> PasswordHash {
    let mut hash = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(rounds).unwrap_or(NonZeroU32::MIN),
        &salt,
        password.expose().as_bytes(),
        &mut hash,
    );
    PasswordHash { rounds, salt, hash }
}

/// Compares in constant time.
pub(super) fn verify(stored: &PasswordHash, password: &Secret) -> bool {
    NonZeroU32::new(stored.rounds).is_some_and(|rounds| {
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            rounds,
            &stored.salt,
            password.expose().as_bytes(),
            &stored.hash,
        )
        .is_ok()
    })
}

/// What is stored of a new password. Slow on purpose: it belongs in a thread.
pub fn password(text: &Secret, salt: [u8; 16]) -> Result<PasswordHash, Refusal> {
    let wrong = if text.expose().chars().count() < PASSWORD_CHARS {
        Code::PasswordShort
    } else if text.expose().len() > TEXT_BYTES {
        Code::BadRequest
    } else {
        return Ok(derive(text, salt, ROUNDS));
    };
    let mut refusal = Refusal::from(wrong);
    refusal.field = Some("password");
    Err(refusal)
}

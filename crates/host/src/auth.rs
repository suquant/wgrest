//! Logins over values and a clock that are passed in. Of a session, a cookie or a code only
//! the hash is kept; a password is kept until it has been checked and no longer.
//!
//! A password comes in three steps, so that the slow one can run in a thread of its own:
//! [`Logins::login`] puts it in the line, [`Logins::next`] hands out one check at a time, and
//! [`Logins::entered`] takes what [`Check::run`] found.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ring::digest;
use serde::{Deserialize, Serialize};

use wgrest_core::code::Code;
use wgrest_core::model::{
    Admin, AdminLogin, Admission, Device, DeviceId, Hash, Name, PasswordHash, Refusal, Secret,
    Setup, State, TokenKind,
};
use wgrest_core::tunnel::{Now, PublicKey};
use wgrest_core::wire::{Auth, LinkInfo, LinkKind, Session};

mod line;
mod secret;

pub use line::{Check, Checked, Entered};
use line::{Miss, Waiting};
pub use secret::password;
use secret::verify;
#[cfg(test)]
use secret::{derive, totp_at};

/// Rounds of a new password. The count is stored with each hash.
const ROUNDS: u32 = 600_000;
const DAY: u64 = 24 * 3600;
const IDLE: u64 = 7 * DAY;
const LONGEST: u64 = 30 * DAY;
const FRESH: u64 = 15 * 60;
/// Sessions kept; the one unused the longest makes room.
const SESSIONS: usize = 256;

/// Who is logged in and who tried, in memory; of a session or cookie only its hash. The keeper
/// holds the one there is. Not `Debug`: it knows addresses.
#[derive(Default)]
pub struct Logins {
    kept: Kept,
    line: Vec<Waiting>,
    running: Option<Waiting>,
    misses: BTreeMap<IpAddr, Miss>,
    /// By the hash of a two-step secret: wrong codes from addresses that are not known.
    codes: BTreeMap<Hash, Miss>,
    /// Addresses that have logged in since the start.
    known: BTreeSet<IpAddr>,
    tickets: u64,
}

/// What outlives a restart of the keeper: hashes, times since boot and names.
#[derive(Default, Serialize, Deserialize)]
struct Kept {
    sessions: BTreeMap<Hash, Held>,
    /// By the hash of a two-step secret: the last time step that was taken.
    used: BTreeMap<Hash, u64>,
    watches: BTreeMap<Hash, Watched>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Held {
    admin: String,
    /// Of the password it was opened with: a new password has a new one.
    salt: [u8; 16],
    cookie: Hash,
    /// Seconds since boot, as the next two.
    made: u64,
    used: u64,
    typed: u64,
}

impl Held {
    fn good(&self, boot: u64) -> bool {
        boot.saturating_sub(self.used) <= IDLE && boot.saturating_sub(self.made) <= LONGEST
    }

    fn admin_stays(&self, state: &State) -> bool {
        matches!(
            admin(state, &self.admin).map(|a| &a.login),
            Some(AdminLogin::Active { password, .. }) if password.salt == self.salt
        )
    }
}

#[derive(Serialize, Deserialize)]
struct Watched {
    device: DeviceId,
    key: PublicKey,
    /// Unix time the link ends.
    until: u64,
}

/// An admin who is logged in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    /// The login name.
    pub admin: String,
    /// The password was typed in the last 15 minutes.
    pub fresh: bool,
}

/// What an open link is for.
#[derive(Debug)]
pub struct Found {
    /// The device that waits, for a device's link.
    pub device: Option<DeviceId>,
    /// What `link_open` answers.
    pub info: LinkInfo,
}

fn admin<'a>(state: &'a State, name: &str) -> Option<&'a Admin> {
    let name = name.to_lowercase();
    state
        .admins
        .iter()
        .find(|a| a.name.as_str().to_lowercase() == name)
}

fn stored(admin: Option<&Admin>) -> Option<&PasswordHash> {
    match &admin?.login {
        AdminLogin::Active { password, .. } | AdminLogin::Preset { password, .. } => Some(password),
        AdminLogin::Invited(_) => None,
    }
}

fn hex(bytes: &[u8]) -> Secret {
    Secret::new(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// What is stored of a code or a token.
pub fn digest(secret: &Secret) -> Hash {
    let mut out = [0; 32];
    let value = digest::digest(&digest::SHA256, secret.expose().as_bytes());
    out.copy_from_slice(value.as_ref());
    Hash(out)
}

impl Logins {
    /// A session for an admin who is in `state` with a password, without asking for it: for a
    /// used first-login or setup link.
    pub fn enter(
        &mut self,
        state: &State,
        name: &str,
        random: [u8; 64],
        now: Now,
    ) -> Result<Session, Refusal> {
        match admin(state, name) {
            Some(Admin {
                name,
                login: AdminLogin::Active { password, .. },
            }) => Ok(self.open(name.as_str(), password.salt, random, now)),
            _ => Err(Code::LoginNeeded.into()),
        }
    }

    fn open(&mut self, name: &str, salt: [u8; 16], random: [u8; 64], now: Now) -> Session {
        let boot = now.boot.as_secs();
        let sessions = &mut self.kept.sessions;
        sessions.retain(|_, held| held.good(boot));
        if sessions.len() >= SESSIONS {
            let idle = sessions.iter().min_by_key(|(_, held)| held.used);
            if let Some(idle) = idle.map(|(hash, _)| *hash) {
                sessions.remove(&idle);
            }
        }
        let (first, second) = halves(random);
        let (session, cookie) = (hex(&first), hex(&second));
        sessions.insert(
            digest(&session),
            Held {
                admin: name.to_owned(),
                salt,
                cookie: digest(&cookie),
                made: boot,
                used: boot,
                typed: boot,
            },
        );
        Session {
            session,
            cookie,
            until: now.wall.saturating_add(LONGEST),
        }
    }

    /// Whose session it is; using it counts against the 7 idle days.
    pub fn session(&mut self, session: &Secret, now: Now) -> Result<Who, Refusal> {
        let boot = now.boot.as_secs();
        let held = self.kept.sessions.get_mut(&digest(session));
        let Some(held) = held.filter(|h| h.good(boot)) else {
            return Err(Code::LoginNeeded.into());
        };
        held.used = boot;
        Ok(Who {
            admin: held.admin.clone(),
            fresh: boot.saturating_sub(held.typed) <= FRESH,
        })
    }

    /// Whether a login still holds, without counting as a use: what an open watch asks before
    /// it is given anything.
    pub fn alive(&self, state: &State, auth: &Auth, now: Now) -> bool {
        match auth {
            Auth::Token(secret) => token(state, secret).is_ok(),
            Auth::Session(secret) => self
                .kept
                .sessions
                .get(&digest(secret))
                .is_some_and(|h| h.good(now.boot.as_secs()) && h.admin_stays(state)),
        }
    }

    /// Whether a page cookie is good.
    pub fn page(&self, cookie: &Secret, now: Now) -> bool {
        let (hash, boot) = (digest(cookie), now.boot.as_secs());
        self.kept
            .sessions
            .values()
            .any(|h| h.cookie == hash && h.good(boot))
    }

    /// Ends one session.
    pub fn logout(&mut self, session: &Secret) {
        self.kept.sessions.remove(&digest(session));
    }

    /// Ends every session of an admin.
    pub fn end(&mut self, admin: &str) {
        let admin = admin.to_lowercase();
        self.kept
            .sessions
            .retain(|_, h| h.admin.to_lowercase() != admin);
    }

    /// What is known of one session, for [`Logins::keep_own`].
    pub(crate) fn own(&self, session: &Secret) -> Option<Held> {
        self.kept.sessions.get(&digest(session)).cloned()
    }

    /// Gives one session back that [`Logins::keep`] has ended, now for its admin's new password.
    /// Not to be done before the change: the files are read in the middle of it, and the session
    /// would not fit the old password any more.
    pub(crate) fn keep_own(&mut self, session: &Secret, own: Held, salt: [u8; 16]) {
        let held = Held { salt, ..own };
        self.kept.sessions.insert(digest(session), held);
    }

    /// Ends the sessions of admins who are gone or have another password. To be called after
    /// every change of the state.
    pub fn keep(&mut self, state: &State) {
        self.kept.sessions.retain(|_, h| h.admin_stays(state));
    }

    /// A code that shows the state of the one device a setup link made, until the link ends.
    pub fn watch(
        &mut self,
        device: DeviceId,
        key: PublicKey,
        until: u64,
        random: [u8; 32],
        now: Now,
    ) -> Secret {
        self.kept.watches.retain(|_, w| w.until > now.wall);
        let code = hex(&random);
        let watched = Watched { device, key, until };
        self.kept.watches.insert(digest(&code), watched);
        code
    }

    /// The device of a watch code, while its link runs and it has the key the link gave it.
    pub fn watched(&self, state: &State, code: &Secret, now: Now) -> Result<DeviceId, Refusal> {
        self.kept
            .watches
            .get(&digest(code))
            .filter(|w| now.wall < w.until)
            .filter(|w| {
                devices(state).any(|d| {
                    d.id == w.device
                        && matches!(&d.admission, Admission::Active(k) if k.public == w.key)
                })
            })
            .map(|w| w.device.clone())
            .ok_or_else(|| Code::LinkGone.into())
    }

    /// The hashes to put in `/run`, so that a restart logs nobody out. `boot` is the kernel's
    /// `boot_id`.
    pub fn save(&self, boot: &str) -> Vec<u8> {
        // Maps with text keys and numbers: this cannot fail.
        serde_json::to_vec(&(boot, &self.kept)).unwrap_or_default()
    }

    /// Takes back what [`Logins::save`] gave, without the sessions that `state` has ended
    /// since. Anything else, or a save from before a reboot, logs everybody out.
    pub fn restore(&mut self, saved: &[u8], boot: &str, state: &State) {
        self.kept = match serde_json::from_slice::<(String, Kept)>(saved) {
            Ok((of, kept)) if of == boot => kept,
            _ => Kept::default(),
        };
        self.keep(state);
    }
}

fn halves(random: [u8; 64]) -> ([u8; 32], [u8; 32]) {
    let (mut first, mut second) = ([0; 32], [0; 32]);
    let (a, b) = random.split_at(32);
    first.copy_from_slice(a);
    second.copy_from_slice(b);
    (first, second)
}

fn devices(state: &State) -> impl Iterator<Item = &Device> {
    state.networks.iter().flat_map(|n| &n.devices)
}

/// The name and kind of a token.
pub fn token(state: &State, token: &Secret) -> Result<(String, TokenKind), Refusal> {
    if !token.expose().starts_with("wgr_") {
        return Err(Code::LoginNeeded.into());
    }
    // Comparing hashes tells nothing about the token by its timing.
    let hash = digest(token);
    state
        .tokens
        .iter()
        .find(|t| t.hash == hash)
        .map(|t| (t.name.to_string(), t.kind))
        .ok_or_else(|| Code::LoginNeeded.into())
}

/// A new one-use code from 256 random bits: what is shown once. Its [`digest`] is what is
/// stored.
pub fn link(random: [u8; 32]) -> Secret {
    hex(&random)
}

/// What a link's code opens, until it is used, cancelled or ended: the state holds its hash
/// only so long.
pub fn find(state: &State, code: &Secret, now: Now) -> Result<Found, Refusal> {
    let hash = digest(code);
    let open = |setup: &Setup| setup.hash == hash && now.wall < setup.until;
    let found = |device: Option<DeviceId>, kind, name: &Name, setup: &Setup| Found {
        device,
        info: LinkInfo {
            kind,
            name: Some(name.to_string()),
            until: setup.until,
        },
    };
    let admins = state.admins.iter().filter_map(|a| match &a.login {
        AdminLogin::Invited(s) if open(s) => Some(found(None, LinkKind::Welcome, &a.name, s)),
        AdminLogin::Active { reset: Some(s), .. } if open(s) => {
            Some(found(None, LinkKind::Password, &a.name, s))
        }
        _ => None,
    });
    let waiting = devices(state).filter_map(|d| match &d.admission {
        Admission::Waiting(Some(s)) if open(s) => {
            Some(found(Some(d.id.clone()), LinkKind::Device, &d.name, s))
        }
        _ => None,
    });
    let first = admins.chain(waiting).next();
    first.ok_or_else(|| Code::LinkGone.into())
}

#[cfg(test)]
mod tests;

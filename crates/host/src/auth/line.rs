//! The line a password waits in, what slows a guesser, and what a right one opens.

use std::hint::black_box;
use std::net::{IpAddr, Ipv6Addr};

use wgrest_core::code::{Code, Value};
use wgrest_core::model::{AdminLogin, Name, PasswordHash, Refusal, Secret, Setup, State};
use wgrest_core::tunnel::Now;
use wgrest_core::wire::{Login, Session, Via};

use super::secret::{derive, TEXT_BYTES};
use super::{admin, digest, halves, hex, stored, verify, Logins, ROUNDS};

/// Passwords that may wait, from addresses that are neither in the VPN nor known.
const LINE: usize = 8;
/// All that may wait. An address has one place, so only a web process that lies gets there.
const PLACES: usize = 64;
/// Misses of one address that cost nothing but the last.
const FREE_MISSES: u32 = 5;
const LONGEST_WAIT: u64 = 300;
/// An address that was quiet for this long starts again.
const FORGOTTEN: u64 = 3600;
/// Addresses whose misses are counted; the one quiet the longest makes room.
const ADDRESSES: usize = 4096;

pub(super) struct Waiting {
    ticket: u64,
    name: String,
    password: Secret,
    code: Option<Secret>,
    from: Option<IpAddr>,
    /// 0 from inside the VPN, 1 known, 2 the rest.
    rank: u8,
    /// The password of somebody who is in already: no code and no new session.
    again: bool,
}

#[derive(Default)]
pub(super) struct Miss {
    count: u32,
    /// Seconds since boot, as the next.
    until: u64,
    last: u64,
}

impl Miss {
    fn more(&mut self, boot: u64) {
        if boot.saturating_sub(self.last) > FORGOTTEN {
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        self.last = boot;
        if let Some(over) = self.count.checked_sub(FREE_MISSES) {
            // 2^9 is past the longest wait.
            self.until = boot + (1 << over.min(9)).min(LONGEST_WAIT);
        }
    }
}

/// One password to check. Slow on purpose: it belongs in a thread.
#[derive(Debug)]
pub struct Check {
    /// Which login it is.
    pub ticket: u64,
    password: Secret,
    stored: PasswordHash,
    /// Rounds that another admin's password has more.
    rest: u32,
}

impl Check {
    /// Derives and compares, for every name in the same time.
    pub fn run(self) -> Checked {
        if self.rest > 0 {
            black_box(derive(&self.password, self.stored.salt, self.rest));
        }
        Checked {
            ticket: self.ticket,
            right: verify(&self.stored, &self.password),
            stored: self.stored,
        }
    }
}

/// What a check found.
#[derive(Debug)]
pub struct Checked {
    ticket: u64,
    right: bool,
    stored: PasswordHash,
}

/// What a right password opens.
#[derive(Debug, PartialEq, Eq)]
pub enum Entered {
    /// A new session.
    Session(Session),
    /// The host preset this password: no session. `setup` is to be saved as the admin's
    /// first-login link, and `code` answers the login.
    Choose {
        /// Whose.
        admin: Name,
        /// The code of the first-login link.
        code: Secret,
        /// What is stored of it.
        setup: Setup,
    },
    /// To [`Logins::current`]: it is the password.
    Right,
}

fn slow_down(wait: u64) -> Refusal {
    let mut refusal = Refusal::from(Code::SlowDown);
    refusal
        .values
        .insert("retry_in".to_owned(), Value::Number(wait));
    refusal
}

/// What the misses of an address are counted under, and whether it is in the VPN. Outside the
/// VPN one machine has a whole IPv6 /64.
fn source(state: &State, ip: IpAddr) -> (IpAddr, bool) {
    let ip = ip.to_canonical();
    let vpn = state
        .networks
        .iter()
        .any(|n| n.address4.contains(ip) || n.address6.is_some_and(|range| range.contains(ip)));
    match ip {
        IpAddr::V6(six) if !vpn => {
            let kept = six.to_bits() & (u128::MAX << 64);
            (IpAddr::V6(Ipv6Addr::from_bits(kept)), false)
        }
        _ => (ip, vpn),
    }
}

impl Logins {
    /// Puts a login in the line and returns its number, or `slow_down`.
    pub fn login(
        &mut self,
        state: &State,
        login: &Login,
        via: Option<&Via>,
        now: Now,
    ) -> Result<u64, Refusal> {
        self.queue(state, login, false, via, now)
    }

    /// The same for the password that somebody who is logged in types again, so that it is
    /// slowed like a login. It opens nothing: the answer is [`Entered::Right`].
    pub fn current(
        &mut self,
        state: &State,
        admin: &str,
        password: &Secret,
        via: Option<&Via>,
        now: Now,
    ) -> Result<u64, Refusal> {
        let login = Login {
            name: admin.to_owned(),
            password: password.clone(),
            code: None,
        };
        self.queue(state, &login, true, via, now)
    }

    // ponytail: a proxy that sends no address leaves only the line to slow a guesser, since
    // one count for all of them would lock the admin out.
    fn queue(
        &mut self,
        state: &State,
        login: &Login,
        again: bool,
        via: Option<&Via>,
        now: Now,
    ) -> Result<u64, Refusal> {
        let code = login.code.as_ref().map_or("", Secret::expose);
        let texts = [login.name.as_str(), login.password.expose(), code];
        if texts.iter().any(|text| text.len() > TEXT_BYTES) {
            return Err(Code::BadRequest.into());
        }
        let from = via.and_then(|v| v.ip).map(|ip| source(state, ip));
        let mut rank = 2;
        if let Some((ip, vpn)) = from {
            let boot = now.boot.as_secs();
            if let Some(miss) = self.misses.get(&ip).filter(|m| m.until > boot) {
                return Err(slow_down(miss.until - boot));
            }
            // One at a time for an address, or a burst would pass before its first miss.
            if self
                .line
                .iter()
                .chain(&self.running)
                .any(|w| w.from == Some(ip))
            {
                return Err(slow_down(1));
            }
            if vpn {
                rank = 0;
            } else if self.known.contains(&ip) {
                rank = 1;
            }
        }
        if self.line.len() >= if rank == 2 { LINE } else { PLACES } {
            return Err(slow_down(1));
        }
        self.tickets += 1;
        self.line.push(Waiting {
            ticket: self.tickets,
            name: login.name.clone(),
            password: login.password.clone(),
            code: login.code.clone(),
            from: from.map(|(ip, _)| ip),
            rank,
            again,
        });
        Ok(self.tickets)
    }

    /// The next password to check; none while one is being checked or nobody waits.
    pub fn next(&mut self, state: &State) -> Option<Check> {
        if self.running.is_some() {
            return None;
        }
        let at =
            (0..self.line.len()).min_by_key(|&i| self.line.get(i).map(|w| (w.rank, w.ticket)))?;
        let waiting = self.line.remove(at);
        // A name that is not there, or that has fewer rounds, takes as long as any other.
        let all = state.admins.iter().filter_map(|a| stored(Some(a)));
        let rounds = all.map(|p| p.rounds).max().unwrap_or(ROUNDS);
        let stored = stored(admin(state, &waiting.name))
            .cloned()
            .unwrap_or(PasswordHash {
                rounds,
                salt: [0; 16],
                hash: [0; 32],
            });
        let check = Check {
            ticket: waiting.ticket,
            password: waiting.password.clone(),
            rest: rounds.saturating_sub(stored.rounds),
            stored,
        };
        self.running = Some(waiting);
        Some(check)
    }

    /// The answer to the login whose check is done, with its number. `state` is the one of
    /// now: an admin may have been removed meanwhile.
    pub fn entered(
        &mut self,
        state: &State,
        checked: Checked,
        random: [u8; 64],
        now: Now,
    ) -> (u64, Result<Entered, Refusal>) {
        let ticket = checked.ticket;
        let answer = match self.running.take() {
            Some(waiting) if waiting.ticket == ticket => {
                self.answer(state, &waiting, &checked, random, now)
            }
            other => {
                self.running = other;
                Err(Code::LoginWrong.into())
            }
        };
        (ticket, answer)
    }

    fn answer(
        &mut self,
        state: &State,
        waiting: &Waiting,
        checked: &Checked,
        random: [u8; 64],
        now: Now,
    ) -> Result<Entered, Refusal> {
        let found = admin(state, &waiting.name)
            .filter(|a| checked.right && stored(Some(a)) == Some(&checked.stored))
            .filter(|a| !matches!(a.login, AdminLogin::Preset { until, .. } if now.wall >= until));
        let Some(admin) = found else {
            self.miss(waiting.from, now);
            return Err(Code::LoginWrong.into());
        };
        if let AdminLogin::Active {
            two_step: Some(secret),
            ..
        } = &admin.login
        {
            if !waiting.again {
                let Some(code) = &waiting.code else {
                    return Err(Code::CodeNeeded.into());
                };
                // Who has the password and many addresses is counted by the secret. The admin
                // comes from the VPN or an address he is known by, and does not notice.
                let whose = digest(&Secret::new(secret.as_str().to_owned()));
                let boot = now.boot.as_secs();
                let guessed = self.codes.get(&whose).filter(|m| m.until > boot);
                if let Some(guessed) = guessed.filter(|_| waiting.rank == 2) {
                    return Err(slow_down(guessed.until - boot));
                }
                if let Err(refusal) = self.code(secret, code, now) {
                    self.miss(waiting.from, now);
                    if waiting.rank == 2 {
                        self.codes
                            .retain(|_, m| boot.saturating_sub(m.last) <= FORGOTTEN);
                        self.codes.entry(whose).or_default().more(boot);
                    }
                    return Err(refusal);
                }
            }
        }
        if let Some(ip) = waiting.from {
            self.misses.remove(&ip);
            self.known.insert(ip);
        }
        if waiting.again {
            return Ok(Entered::Right);
        }
        match &admin.login {
            AdminLogin::Preset { until, .. } => {
                let (first, _) = halves(random);
                let code = hex(&first);
                Ok(Entered::Choose {
                    admin: admin.name.clone(),
                    setup: Setup {
                        hash: digest(&code),
                        until: *until,
                    },
                    code,
                })
            }
            AdminLogin::Active { password, .. } => Ok(Entered::Session(self.open(
                admin.name.as_str(),
                password.salt,
                random,
                now,
            ))),
            AdminLogin::Invited(_) => Err(Code::LoginWrong.into()),
        }
    }

    fn miss(&mut self, from: Option<IpAddr>, now: Now) {
        let Some(ip) = from else { return };
        let boot = now.boot.as_secs();
        if self.misses.len() >= ADDRESSES && !self.misses.contains_key(&ip) {
            let quiet = self.misses.iter().min_by_key(|(_, m)| m.last);
            if let Some(quiet) = quiet.map(|(ip, _)| *ip) {
                self.misses.remove(&quiet);
            }
        }
        self.misses.entry(ip).or_default().more(boot);
    }
}

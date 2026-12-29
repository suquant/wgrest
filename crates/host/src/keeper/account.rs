//! The ForestVPN account: what the engine says of it, the place, pairing, linking and signing
//! out. Every call is made in a thread of its own.

use std::thread;
use std::time::{Duration, Instant};

use wgrest_core::code::Code;
use wgrest_core::model::{Change, Exit, ExitId, Location, Refusal, Secret};
use wgrest_core::tunnel::Now;
use wgrest_core::wire::{
    Answer, AppsLive, Document, EngineState, ExitStatus, FirewallFound, ForestVpnAsk, LocationDoc,
    LogAction, Pair, Problem, RefusedChange, Tier, Written, WrittenObject,
};

use super::change::How;
use super::exits::HOLD;
use super::{Job, Keeper, To};
use crate::forestvpn::Client;
use crate::seams::UnitName;

/// How long a refusal is left alone when the engine names no end of it.
const REFUSED_FOR: u64 = 3600;

/// An engine that has not answered for this long while its unit runs is started again.
const HUNG: Duration = Duration::from_secs(30);

/// What the keeper asks of ForestVPN; `forestvpn::Client` is the real one.
pub trait ForestVpn: Send + Sync {
    /// What the engine says of itself.
    fn status(&self) -> Result<ExitStatus, Refusal>;
    /// The places of the catalogue.
    fn locations(&self) -> Result<Vec<LocationDoc>, Refusal>;
    /// Changes the place; `spend` is the admin's word that it may cost a Free connection.
    fn set_location(&self, place: &Location, spend: bool) -> Result<(), Refusal>;
    /// Starts pairing.
    fn pair(&self) -> Result<Pair, Refusal>;
    /// Gives pairing up.
    fn pair_end(&self) -> Result<(), Refusal>;
    /// Signs in with an account number.
    fn link(&self, account: &Secret) -> Result<(), Refusal>;
    /// Signs out.
    fn unlink(&self) -> Result<(), Refusal>;
    /// Reads where this server stands for the apps and sends what is due.
    fn apps_tick(&self, wanted: bool, found: &[FirewallFound], now: Now) -> AppsLive;
}

impl ForestVpn for Client {
    fn status(&self) -> Result<ExitStatus, Refusal> {
        Client::status(self)
    }
    fn locations(&self) -> Result<Vec<LocationDoc>, Refusal> {
        Client::locations(self)
    }
    fn set_location(&self, place: &Location, spend: bool) -> Result<(), Refusal> {
        Client::set_location(self, place, spend)
    }
    fn pair(&self) -> Result<Pair, Refusal> {
        Client::pair(self)
    }
    fn pair_end(&self) -> Result<(), Refusal> {
        Client::pair_end(self)
    }
    fn link(&self, account: &Secret) -> Result<(), Refusal> {
        Client::link(self, account)
    }
    fn unlink(&self) -> Result<(), Refusal> {
        Client::unlink(self)
    }
    fn apps_tick(&self, wanted: bool, found: &[FirewallFound], now: Now) -> AppsLive {
        Client::apps_tick(self, wanted, found, now)
    }
}

/// What is known of the account, also while the unit does not run.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Account {
    pub linked: bool,
    pub free: bool,
}

/// The file's place as ForestVPN refused it: until when it is not asked for again. Kept in a
/// file, so that the admin's word outlives the keeper.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Refused {
    place: Location,
    code: String,
    /// Unix time.
    again: u64,
    /// The admin's word, still good for one try.
    word: bool,
    /// The plan it was refused on: on another one it may be over.
    premium: bool,
}

impl Refused {
    /// The line of the file that `keep_refused` writes.
    fn read(line: &str) -> Option<Self> {
        let mut words = line.split(' ');
        Some(Self {
            place: words.next()?.parse().ok()?,
            code: words.next()?.to_owned(),
            again: words.next()?.parse().ok()?,
            word: words.next()? == "1",
            premium: words.next()? == "1",
        })
    }
}

/// What a sign-out is for.
pub(super) enum Then {
    /// The admin asked to unlink.
    Unlink,
    /// The engine is removed.
    Remove,
}

/// Asks again while nobody listens: the unit may just have been started.
pub(super) fn patiently<T>(mut call: impl FnMut() -> Result<T, Refusal>) -> Result<T, Refusal> {
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        match call() {
            Err(r) if r.code == Code::ExitNoAnswer && Instant::now() < end => {
                thread::sleep(Duration::from_millis(250));
            }
            done => return done,
        }
    }
}

impl Keeper {
    /// Takes what the engine says of itself.
    pub(super) fn said_status(&mut self, status: Result<ExitStatus, Refusal>) {
        self.away.reading = false;
        let now = self.now().boot;
        let Ok(status) = status else {
            self.away.status = None;
            self.restart_silent_exit(now);
            return;
        };
        self.away.silent = None;
        use EngineState::{Connecting, NotRunning, WaitingNetwork};
        // While it starts it does not know its account yet, which is not "no account".
        let knows =
            status.linked || !matches!(status.state, NotRunning | Connecting | WaitingNetwork);
        if knows {
            let free = !status.linked || status.tier != Some(Tier::Premium);
            self.remember(Some(Account {
                linked: status.linked,
                free,
            }));
        }
        if status.linked {
            self.away.pair = None;
        }
        self.away.status = Some(status);
        self.set_place();
        self.fall_back();
    }

    fn restart_silent_exit(&mut self, now: Duration) {
        let (since, tries, next) = self.away.silent.get_or_insert((now, 0, Duration::ZERO));
        if now.saturating_sub(*since) < HUNG || now < *next {
            return;
        }
        // 1, 2, 4 ... 10 minutes between tries.
        *next = now + Duration::from_secs(60 * (1_u64 << (*tries).min(4)).min(10));
        *tries += 1;
        if self.parts.supervisor.running(UnitName::Exit) == Ok(true) {
            if let Err(fault) = self.parts.supervisor.stop(UnitName::Exit) {
                eprintln!("restart of the exit: {}", fault.code);
            }
            self.run_routine();
        }
    }

    /// The word was for the exit that was there: one that comes back asks nothing by itself.
    pub(super) fn forget_refused_without_exit(&mut self) {
        if self.wanted_place().is_none() {
            self.keep_refused(None);
        }
    }

    fn wanted_place(&self) -> Option<Location> {
        self.want.exits.iter().find_map(|e| match e {
            Exit::ForestVpn { location, .. } => Some(location.clone()),
            Exit::File { .. } => None,
        })
    }

    /// The file's place is the one the engine is to use. On Free a change may cost one of the
    /// day's connections, so it is made only with the admin's word, once, and once more after
    /// a refusal is over.
    fn set_place(&mut self) {
        let wanted = self.wanted_place();
        if self
            .away
            .refused
            .as_ref()
            .is_some_and(|r| wanted.as_ref() != Some(&r.place))
        {
            self.keep_refused(None);
        }
        if self.away.carried != wanted {
            self.away.carried = None;
        }
        let Some(status) = &self.away.status else {
            return;
        };
        let running = !matches!(status.state, EngineState::NotRunning | EngineState::Unknown);
        let Some(place) = wanted.filter(|_| running) else {
            return;
        };
        if status.location.as_ref() == Some(&place) {
            (self.away.word, self.away.picked) = (false, false);
            self.keep_refused(None);
            return;
        }
        let premium = status.tier == Some(Tier::Premium);
        let now = self.now().wall;
        let named = status.until.filter(|at| *at > now);
        // The engine still tells of an old refusal while a new choice is on its way.
        let said = (status.refused_change.as_ref())
            .filter(|r| r.location == place && !self.away.placing && !self.away.picked);
        let mut refused = self.away.refused.clone();
        if let Some(said) = said {
            let old = refused.take();
            let again = old.as_ref().map_or(now + REFUSED_FOR, |r| r.again);
            refused = Some(Refused {
                place: place.clone(),
                code: said.code.clone(),
                // The engine's latest word.
                again: named.unwrap_or(again),
                // A new record has the word only if the ask that it answers carried it.
                word: (old.as_ref()).map_or_else(
                    || self.away.carried.take().as_ref() == Some(&place),
                    |r| r.word,
                ),
                premium: old.map_or(premium, |r| r.premium),
            });
        }
        // Another plan may take what the old one refused.
        refused = refused.filter(|r| r.premium || !premium);
        // The later try, with the word as it stood before it.
        let mut retry = None;
        if let Some(r) = &mut refused {
            if now >= r.again && (premium || r.word) && !self.away.placing {
                retry = Some(r.word);
                (r.word, r.again) = (false, now + REFUSED_FOR);
            }
        }
        let waits = refused.is_some() && retry.is_none();
        self.keep_refused(refused);
        if waits || self.away.placing || !(retry.is_some() || self.away.word || premium) {
            return;
        }
        self.away.carried = self.away.word.then(|| place.clone());
        (self.away.placing, self.away.word, self.away.picked) = (true, false, false);
        let account = self.parts.forestvpn.clone();
        self.spawn(move || Job::Placed(retry, account.set_location(&place, true)));
    }

    /// What the page and the shell say of a refusal.
    pub(super) fn refused_change(&self) -> Option<RefusedChange> {
        let refused = self.away.refused.as_ref()?;
        let premium = self.away.account.is_some_and(|a| !a.free);
        (self.wanted_place().as_ref() == Some(&refused.place)).then(|| RefusedChange {
            location: refused.place.clone(),
            code: refused.code.clone(),
            again: (premium || refused.word).then_some(refused.again),
        })
    }

    pub(super) fn placed(&mut self, retry: Option<bool>, done: Result<(), Refusal>) {
        self.away.placing = false;
        let Err(e) = done else {
            return;
        };
        eprintln!("place: {}", e.code);
        // The engine did not take the later try, as before it has its list of places: nothing
        // was spent, so the word stays and the try is made again.
        if matches!(e.code, Code::NotFound | Code::BadRequest) {
            if let (Some(word), Some(mut r)) = (retry, self.away.refused.clone()) {
                (r.word, r.again) = (word, self.now().wall + 60);
                self.keep_refused(Some(r));
            }
        }
    }

    /// The admin chose a place and was told what it may cost.
    pub(super) fn given_word(&mut self, spend: bool) {
        self.away.word = spend;
        // A call that brings no word on Free chooses nothing: the wait stays.
        if spend || self.away.account.is_some_and(|a| !a.free) {
            self.away.picked = true;
            self.keep_refused(None);
        }
        self.away.next = Duration::ZERO;
    }

    pub(super) fn keep_refused(&mut self, refused: Option<Refused>) {
        if self.away.refused == refused {
            return;
        }
        let line = refused.as_ref().map_or(String::new(), |r| {
            let (word, premium) = (u8::from(r.word), u8::from(r.premium));
            format!("{} {} {} {word} {premium}", r.place, r.code, r.again)
        });
        self.away.refused = refused;
        let file = self.parts.log.with_file_name("refused");
        if let Err(e) = crate::net::write_private(&file, &line) {
            super::said("refused place", e);
        }
    }

    fn recall_refused(&mut self) {
        let file = self.parts.log.with_file_name("refused");
        let line = std::fs::read_to_string(file).unwrap_or_default();
        self.away.refused = Refused::read(&line);
    }

    fn account_file(&self) -> std::path::PathBuf {
        self.parts.log.with_file_name("account")
    }

    /// Keeps what is known of the account over restarts: the unit does not always run.
    pub(super) fn remember(&mut self, account: Option<Account>) {
        if self.away.account == account {
            return;
        }
        self.away.account = account;
        let word = match account {
            Some(Account { linked: false, .. }) => "none",
            Some(Account { free: true, .. }) => "free",
            Some(_) => "premium",
            None => "",
        };
        if let Err(e) = crate::net::write_private(&self.account_file(), word) {
            super::said("account", e);
        }
    }

    pub(super) fn recall(&mut self) {
        self.recall_refused();
        let word = std::fs::read_to_string(self.account_file()).unwrap_or_default();
        let account = |linked, free| Some(Account { linked, free });
        self.away.account = match word.as_str() {
            "none" => account(false, true),
            "free" => account(true, true),
            "premium" => account(true, false),
            _ => None,
        };
    }

    /// Why nothing of ForestVPN can be asked here.
    fn forestvpn_here(&self) -> Result<(), Refusal> {
        let ctx = self.parts.machine.forestvpn();
        if self.parts.machine.host().exits_and_engines_off {
            Err(Code::TurnedOffByHost.into())
        // A router without the package is a router all the same.
        } else if ctx.openwrt || self.parts.machine.facts().is_ok_and(|f| f.openwrt) {
            Err(Code::PackageOwnsRouting.into())
        } else if !ctx.engine {
            Err(Code::EngineMissing.into())
        } else {
            Ok(())
        }
    }

    /// Starts the unit for a while, if it does not run for something else.
    pub(super) fn hold_unit(&mut self) {
        self.away.hold = self.now().boot + HOLD;
        self.run_routine();
    }

    pub(super) fn locations(&mut self, to: To) -> Result<(), Refusal> {
        self.forestvpn_here()?;
        let account = self.parts.forestvpn.clone();
        self.spawn_asked(move || {
            let places = account.locations();
            Job::Answered(to, places.map(|p| Answer::Doc(Document::Locations(p))))
        })
    }

    /// The calls of ForestVPN that are not changes. Their answers come when the engine's do.
    pub(super) fn ask_forestvpn(
        &mut self,
        to: To,
        ask: ForestVpnAsk,
        https: bool,
        how: How,
    ) -> Result<(), Refusal> {
        if let ForestVpnAsk::Unlink = ask {
            return self.sign_out(to, how, Then::Unlink);
        }
        if matches!(ask, ForestVpnAsk::Link(_)) && !https {
            return Err(Code::PairingHttps.into());
        }
        self.forestvpn_here()?;
        self.room()?;
        let account = self.parts.forestvpn.clone();
        match ask {
            ForestVpnAsk::Pair => {
                self.hold_unit();
                self.spawn_asked(move || Job::Paired(to, patiently(|| account.pair())))
            }
            ForestVpnAsk::PairEnd => {
                self.away.pair = None;
                self.spawn_asked(move || {
                    Job::Answered(to, account.pair_end().map(|()| Answer::Done))
                })
            }
            ForestVpnAsk::Link(number) => {
                self.hold_unit();
                self.spawn_asked(move || Job::Linked(to, how, patiently(|| account.link(&number))))
            }
            ForestVpnAsk::Unlink => Ok(()),
        }
    }

    pub(super) fn paired(&mut self, to: To, pair: Result<Pair, Refusal>) {
        let result = pair.map(|pair| {
            self.away.pair = Some(pair.clone());
            self.hold_unit();
            Answer::Pairing(pair)
        });
        self.finish(to, result.map_err(Into::into));
    }

    pub(super) fn linked(&mut self, to: To, how: How, done: Result<(), Refusal>) {
        let result = done.map(|()| {
            // The plan comes with the next reading; until then it is taken for Free.
            self.remember(Some(Account {
                linked: true,
                free: true,
            }));
            self.away.next = Duration::ZERO;
            self.hold_unit();
            self.note(&how.by, LogAction::SettingsChanged, None, None);
            Answer::Written(Box::new(self.written(None)))
        });
        self.finish(to, result.map_err(Into::into));
    }

    /// Signs out in a thread; the unit is started for it if nothing else runs it.
    pub(super) fn sign_out(&mut self, to: To, how: How, then: Then) -> Result<(), Refusal> {
        self.room()?;
        self.hold_unit();
        let account = self.parts.forestvpn.clone();
        self.spawn_asked(move || Job::Unlinked(to, how, then, patiently(|| account.unlink())))
    }

    pub(super) fn signed_out(&mut self, to: To, how: How, then: Then, done: Result<(), Refusal>) {
        if done.is_ok() {
            self.away.status = None;
            self.remember(Some(Account {
                linked: false,
                free: true,
            }));
        }
        let result = match (then, done) {
            (Then::Unlink, Ok(())) => self.unlinked(how),
            (Then::Unlink, Err(e)) => Err(e.into()),
            // The engine goes all the same; ForestVPN's app can still remove this server.
            (Then::Remove, done) => {
                if let Err(e) = done {
                    eprintln!("sign out: {}", e.code);
                }
                self.remove_engine(how).map(|()| Answer::Done)
            }
        };
        self.finish(to, result);
    }

    /// Switches the apps off and removes the ForestVPN exit, which moves its devices to
    /// Direct.
    // ponytail: two saves; the first alone already leaves nothing that uses the account wrongly.
    pub(super) fn turn_off_forestvpn(&mut self, how: How) -> Result<Written, Problem> {
        let by = how.by.clone();
        let off = Change::ForestVpnApps {
            on: false,
            spend_connection: false,
        };
        let mut written = self.make(off, how)?.written;
        if self.want.exits.iter().any(|e| e.id() == ExitId::ForestVpn) {
            let how = self.how(&by, None, true);
            written = self
                .make(Change::RemoveExit(ExitId::ForestVpn), how)?
                .written;
        }
        Ok(written)
    }

    /// What follows the sign-out that the admin asked for.
    pub(super) fn unlinked(&mut self, how: How) -> Result<Answer, Problem> {
        let mut written = self.turn_off_forestvpn(how)?;
        written.object = Some(WrittenObject::Apps(None));
        Ok(Answer::Written(Box::new(written)))
    }
}

//! The place that ForestVPN refused: what is kept of it, in memory and in a file, and what is
//! said of it.

use wgrest_core::model::Location;
use wgrest_core::wire::RefusedChange;

use super::Keeper;

/// When a refused place may be asked for again, if the engine names no better time.
pub(super) fn next_try(code: &str, now: u64) -> u64 {
    if code == DATA_CAP {
        // The day's data starts anew at midnight UTC. The engine may answer from memory for a
        // while after.
        (now / 86_400 + 1) * 86_400 + 300
    } else {
        now + 3600
    }
}

/// The data limit, of whose end the engine names only a guess.
pub(super) const DATA_CAP: &str = "cp.data_cap_reached";

/// The file's place as ForestVPN refused it: until when it is not asked for again. Kept in a
/// file, so that the admin's word outlives the keeper.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Refused {
    pub place: Location,
    pub code: String,
    /// Unix time.
    pub again: u64,
    /// The admin's word, still good for one try.
    pub word: bool,
    /// The plan it was refused on: on another one it may be over.
    pub premium: bool,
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

impl Keeper {
    /// The word was for the exit that was there: one that comes back asks nothing by itself.
    pub(super) fn forget_refused_without_exit(&mut self) {
        if self.wanted_place().is_none() {
            self.keep_refused(None);
        }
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

    /// Takes the admin's word back and goes on saying what was refused.
    pub(super) fn drop_word(&mut self) {
        let refused = self.away.refused.clone();
        self.keep_refused(refused.map(|r| Refused { word: false, ..r }));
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

    pub(super) fn recall_refused(&mut self) {
        let file = self.parts.log.with_file_name("refused");
        let line = std::fs::read_to_string(file).unwrap_or_default();
        self.away.refused = Refused::read(&line);
    }
}

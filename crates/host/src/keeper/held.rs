//! What a full disk did not take: a pause, a removal and an end are in effect at once, and are
//! written when there is room again.

use wgrest_core::change::change;
use wgrest_core::model::{Change, State};

use super::change::How;
use super::Keeper;

impl Keeper {
    /// Keeps what a full disk did not take where a restart of the keeper finds it. An end needs
    /// no note: the date is in the file.
    pub(super) fn keep_held(&self) {
        let held = self.held.iter().filter(|c| !matches!(c, Change::End(_)));
        // Names and ids: this cannot fail.
        let text = serde_json::to_vec(&held.collect::<Vec<_>>()).unwrap_or_default();
        self.keep_in_run("held", &text);
    }

    pub(super) fn recall_held(&mut self) {
        let saved = std::fs::read(self.parts.run.join("held"));
        let held = saved.ok().and_then(|s| serde_json::from_slice(&s).ok());
        self.held = held.unwrap_or_default();
        self.want = self.with_held();
    }

    /// The saved state with what a full disk did not take.
    pub(super) fn with_held(&mut self) -> State {
        let mut state = self.loaded.state.clone();
        // To pause or remove a device it does not matter what the machine is like.
        let facts = self.parts.machine.facts().unwrap_or_default();
        let Ok(ctx) = self.ctx_with(&How::own(), facts) else {
            return self.want.clone();
        };
        // What is gone from the files needs no holding any more.
        self.held.retain(|what| match change(&state, what, &ctx) {
            Ok(new) => {
                state = new;
                true
            }
            Err(_) => false,
        });
        state
    }
}

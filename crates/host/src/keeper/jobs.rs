//! Work that is too slow for the thread that owns the state: each piece runs in a thread of its
//! own, and there is an end to how many there are.

use std::thread;

use wgrest_core::code::{Code, Value};
use wgrest_core::model::Refusal;

use super::{Event, Job, Keeper};

/// Slow jobs that somebody asked for at once; one password of a login is checked at a time
/// beside them.
const JOBS: usize = 8;
/// Threads at once for what every network and every exit asks for, of which there may be hundreds.
/// One that the system does not start would end the program.
const THREADS: usize = 32;

impl Keeper {
    /// Runs slow work in a thread of its own; its result comes back as an event.
    pub(super) fn spawn(&mut self, work: impl FnOnce() -> Job + Send + 'static) {
        let sender = self.sender.clone();
        thread::spawn(move || {
            // The keeper is gone only when the process ends.
            let _ = sender.send(Event::Done(Box::new(work())));
        });
    }

    /// The same, a few at a time.
    pub(super) fn spawn_in_turn(&mut self, work: impl FnOnce() -> Job + Send + 'static) {
        self.turns.push_back(Box::new(work));
        self.next_turns();
    }

    /// One that ran in turn is done.
    pub(super) fn turn_over(&mut self, job: &Job) {
        if matches!(job, Job::Read(..) | Job::Probed(..)) {
            self.in_turn -= 1;
            self.next_turns();
        }
    }

    fn next_turns(&mut self) {
        while self.in_turn < THREADS {
            let Some(work) = self.turns.pop_front() else {
                return;
            };
            self.in_turn += 1;
            self.spawn(work);
        }
    }

    /// Refuses more slow jobs at once than there is room for.
    pub(super) fn room(&self) -> Result<(), Refusal> {
        if self.jobs < JOBS {
            return Ok(());
        }
        let mut refusal = Refusal::from(Code::SlowDown);
        let wait = Value::Number(1);
        refusal.values.insert("retry_in".to_owned(), wait);
        Err(refusal)
    }

    /// The same for work that a message asks for, of which there is no end if nobody counts.
    pub(super) fn spawn_asked(
        &mut self,
        work: impl FnOnce() -> Job + Send + 'static,
    ) -> Result<(), Refusal> {
        self.room()?;
        self.jobs += 1;
        let sender = self.sender.clone();
        thread::spawn(move || {
            let _ = sender.send(Event::Asked(Box::new(work())));
        });
        Ok(())
    }
}

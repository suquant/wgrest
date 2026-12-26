//! Backups: sealed out and restored, both behind a passphrase that is slow to try.

use wgrest_core::code::Code;
use wgrest_core::model::{Bundle, Change, Refusal, Secret};
use wgrest_core::wire::{
    Answer, Auth, BackupAsk, LogAction, Problem, RestoreAsk, Via, Written, WrittenObject,
};

use super::asks::By;
use super::change::How;
use super::{random, Job, Keeper, To};

/// An opened backup on its way to be restored.
pub(super) struct Opened {
    bundle: Result<Bundle, Refusal>,
    how: How,
    login: Option<Auth>,
    /// From the root shell the commands of the backup stay.
    commands: bool,
}

impl Keeper {
    pub(super) fn backup(&mut self, to: To, ask: BackupAsk, by: &By) -> Result<(), Problem> {
        self.room()?;
        let mut bundle = self.loaded.raw.clone();
        bundle.made = self.now().wall;
        let name = by.name().to_owned();
        self.note(&name, LogAction::BackedUp, None, None);
        match ask.passphrase {
            Some(passphrase) => {
                let random = random()?;
                let login = by.login();
                self.spawn_asked(move || Job::Sealed(to, login, bundle.seal(&passphrase, random)))?;
            }
            // Only the shell gets here without one.
            None => {
                let text = serde_json::to_string(&bundle).map_err(|_| Code::BackupDamaged)?;
                self.reply(to, Answer::Backup(Secret::new(text)));
            }
        }
        Ok(())
    }

    pub(super) fn sealed(&mut self, to: To, login: Option<&Auth>, sealed: Result<Secret, Refusal>) {
        let stands = self.stands(login);
        self.finish(to, stands.and_then(|()| Ok(Answer::Backup(sealed?))));
    }

    pub(super) fn restore(
        &mut self,
        to: To,
        ask: RestoreAsk,
        by: &By,
        via: Option<&Via>,
    ) -> Result<(), Problem> {
        self.one_at_a_time()?;
        let shell = matches!(by, By::Shell);
        let how = self.how(by.name(), via, ask.confirm_now && shell);
        let login = by.login();
        self.spawn_asked(move || {
            let bundle = Bundle::open(&ask.file, ask.passphrase.as_ref());
            let opened = Opened {
                bundle,
                how,
                login,
                commands: shell,
            };
            Job::Opened(to, opened)
        })?;
        Ok(())
    }

    pub(super) fn opened(&mut self, to: To, opened: Opened) {
        let result = self.restored(opened).map(|w| Answer::Written(Box::new(w)));
        self.finish(to, result);
    }

    fn restored(&mut self, opened: Opened) -> Result<Written, Problem> {
        self.stands(opened.login.as_ref())?;
        let bundle = opened.bundle?;
        let commands = |bundle: &Bundle| -> Vec<String> {
            let texts = bundle.files.values();
            texts
                .flat_map(|t| wgrest_core::conf::commands(t.expose()))
                .collect()
        };
        let brought = commands(&bundle);
        let what = Change::Restore {
            bundle: Box::new(bundle),
            commands: opened.commands,
        };
        // What the files say after this restore, saved or still waiting.
        let mut written = self.make(what, opened.how)?.written;
        let kept = match &self.pending {
            Some(pending) => commands(pending.files()),
            None => commands(&self.loaded.raw),
        };
        let devices = self.want.networks.iter().map(|n| n.devices.len() as u32);
        written.object = Some(WrittenObject::Restored {
            devices: devices.sum(),
            address: self.want.server.address.clone(),
            left_out: brought.into_iter().filter(|c| !kept.contains(c)).collect(),
        });
        Ok(written)
    }
}

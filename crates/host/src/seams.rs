//! The three traits, each with two real adapters. Time and the machine's facts are arguments.
#![deny(missing_docs)]

use wgrest_core::code::Code;
use wgrest_core::model::{BrokenFile, Bundle, IfName, Revision, Secret, State};
use wgrest_core::tunnel::{Op, Seen};
use wgrest_core::wire::Fault;

/// A network's engine: the kernel over netlink, or fvpnq over its text socket.
pub trait Engine: Send + Sync {
    /// What it has now; none if the interface does not exist.
    fn read(&self, net: &IfName) -> Result<Option<Seen>, Fault>;
    /// Sends the ops in order and stops at the first error; `converge` reads back.
    fn send(&self, net: &IfName, ops: &[Op]) -> Result<(), Fault>;
}

/// Where the state lives: files on Linux, UCI on OpenWrt. After a crash at any point of `save`,
/// `load` gives `from` or `to`, never a mix.
pub trait Store {
    /// Reads the accepted state, finishing a save that was cut.
    fn load(&mut self) -> Result<Loaded, StoreError>;
    /// Size, time and inode of each state file, to see that somebody else wrote.
    fn stamp(&self) -> Result<Stamp, StoreError>;
    /// Each network file that is not as it was last accepted, or is not ours, with its text as
    /// it lies there; none where the file was deleted.
    fn found(&self) -> Result<Vec<(IfName, Option<Secret>)>, StoreError>;
    /// Writes `to` in place of `from`, or nothing. `from.raw` is what the caller believes is on
    /// the disk: only the files in which `to` differs from it are written or removed, and if one
    /// of those does not hold those bytes the answer is `ChangedOnDisk`. So to undo or apply an
    /// outside edit is to save from the found text.
    fn save(&mut self, from: &Loaded, to: &Bundle) -> Result<Loaded, StoreError>;
    /// UCI: keep a copy of `old` to go back to after a restart, or drop it. Files: nothing.
    fn hold(&mut self, old: Option<&Loaded>) -> Result<(), StoreError>;
}

/// The state as it was read, with the text it came from.
#[derive(Clone, Debug, PartialEq)]
pub struct Loaded {
    /// What the files say.
    pub state: State,
    /// Their text, which an edit changes line by line.
    pub raw: Bundle,
    /// The hash of that text.
    pub revision: Revision,
    /// Files that could not be read.
    pub broken: Vec<BrokenFile>,
}

/// What tells that a file was touched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stamp(pub Vec<FileStamp>);

/// One state file as the file system sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileStamp {
    /// Its path.
    pub path: std::path::PathBuf,
    /// Its size in bytes.
    pub size: u64,
    /// Its modification time: seconds and nanoseconds.
    pub modified: (i64, i64),
    /// Its inode.
    pub inode: u64,
}

/// Why the state could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// Somebody else wrote since `load`; nothing was written.
    ChangedOnDisk,
    /// No space, or the disk is read only; nothing was written.
    DiskFull,
    /// LuCI's own undo clock runs; nothing was written.
    Pending,
    /// There is no readable state and no accepted copy.
    Broken(BrokenFile),
    /// This part is not ready.
    NotReady,
    /// What holds the state refuses the new one, such as `fw4 check`; nothing was written.
    Refused(Code),
    /// Another error of the system, as its number; nothing was written.
    Io(i32),
}

impl StoreError {
    /// The code that the caller is told.
    pub fn code(&self) -> Code {
        match self {
            Self::ChangedOnDisk => Code::ChangedOnDisk,
            Self::DiskFull => Code::DiskFull,
            Self::Io(_) => Code::NotApplied,
            Self::Refused(code) => *code,
            Self::Pending => Code::ChangePending,
            Self::Broken(_) => Code::FileInvalid,
            Self::NotReady => Code::NotReady,
        }
    }
}

/// Who starts and stops the engine units: systemd, procd, or the keeper itself in a container.
pub trait Supervisor: Send + Sync {
    /// Starts what does not run, and restarts only if the definition changed. May be repeated.
    fn ensure(&self, unit: &Unit) -> Result<(), Fault>;
    /// Stops it; a unit that does not run is fine.
    fn stop(&self, name: UnitName) -> Result<(), Fault>;
    /// Whether it is to be stopped: it runs, or it ended and is started again.
    fn running(&self, name: UnitName) -> Result<bool, Fault>;
}

/// The only units there are; no name can be made from outside.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum UnitName {
    /// `fv run` for one network on fvpnq.
    Network(IfName),
    /// `fv up`, the ForestVPN exit.
    Exit,
}

impl std::fmt::Display for UnitName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(net) => write!(f, "wgrest-fv@{net}.service"),
            Self::Exit => f.write_str("wgrest-exit.service"),
        }
    }
}

/// How a unit is run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    /// Which one.
    pub name: UnitName,
    /// The engine's binary.
    pub program: std::path::PathBuf,
    /// Its arguments.
    pub args: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each engine is read in its own thread, so that one that hangs holds nothing else up.
    #[test]
    fn engines_and_supervisors_go_into_threads() {
        fn shared<T: Send + Sync + ?Sized>() {}
        shared::<dyn Engine>();
        shared::<dyn Supervisor>();
    }

    #[test]
    fn units_and_store_errors_have_their_names() {
        let net = "wg0".parse().unwrap();
        assert_eq!(UnitName::Network(net).to_string(), "wgrest-fv@wg0.service");
        assert_eq!(UnitName::Exit.to_string(), "wgrest-exit.service");
        assert_eq!(StoreError::Pending.code(), Code::ChangePending);
        // A file that cannot be changed is not a full disk.
        assert_eq!(StoreError::Io(1).code(), Code::NotApplied);
        assert_eq!(StoreError::Refused(Code::NotReady).code(), Code::NotReady);
    }
}

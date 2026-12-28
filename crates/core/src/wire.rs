//! The messages between the keeper and web or the shell: one JSON line each way.
//! `documents` holds what they answer with, `machine` what is known of the machine.
#![deny(missing_docs)]

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::code::{Code, Values};
use crate::model::{Certificate, HostName, Name, Refusal, Secret};
use crate::tunnel::IpNet;

mod documents;
mod live;
mod log;
mod machine;
mod requests;

pub use documents::*;
pub use live::*;
pub use log::*;
pub use machine::*;
pub use requests::*;

/// The longest line either side takes.
pub const MAX_LINE: usize = 4 * 1024 * 1024;

/// ForestVPN's signed list of files, as it waits in web's `incoming/` for the keeper.
pub const ENGINE_LIST: &str = "release.json";
/// The signature of that list.
pub const ENGINE_SIGNATURE: &str = "release.json.sig";
/// The archive for this machine.
pub const ENGINE_ARCHIVE: &str = "engine.tar.gz";
/// The largest archive that either side takes.
pub const ENGINE_LARGEST: usize = 32 << 20;

/// This machine in that list; empty where there is no engine for it.
pub fn engine_machine() -> &'static str {
    match std::env::consts::ARCH {
        same @ ("x86_64" | "aarch64" | "riscv64") => same,
        "arm" if cfg!(target_abi = "eabihf") => "armv7",
        // This build also serves ARMv7 routers without a floating point unit. The engine needs
        // one: there it fails at `--version`, and nothing is installed.
        "arm" => "armv6",
        "x86" => "i686",
        "mips" if cfg!(target_endian = "little") => "mipsel",
        "mips" => "mips",
        _ => "",
    }
}

/// What web or the shell sends.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    /// Chosen by the sender; the answer carries it back.
    pub id: u64,
    /// Where the request came from. The shell sends none. The keeper knows the shell by its
    /// socket only: on web's socket a message without `via` is refused, and so are
    /// `admin_link` and a `backup` without a passphrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Via>,
    /// The login, which the keeper checks on every message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    /// What is asked.
    #[serde(rename = "do")]
    pub act: Do,
}

/// What web knows about the request it carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Via {
    /// The source address; none from a proxy that sends none.
    #[serde(default)]
    pub ip: Option<IpAddr>,
    /// Whether the browser used HTTPS.
    pub https: bool,
    /// Counts up with each accepted connection, so a confirm can prove it is newer.
    pub connection: u64,
    /// The `Host` the browser used.
    #[serde(default)]
    pub host: Option<HostName>,
}

/// A login as a message carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Auth {
    /// An admin's session.
    Session(Secret),
    /// A program's token.
    Token(Secret),
}

/// Everything that can be asked. No variant carries a command, a path or firewall text. Each
/// is answered by the [`Answer`] its line names, or by `error`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Do {
    /// Version, build, limits and certificate mode. Needs no login.
    /// Answered by `hello`.
    Hello,
    /// Name and password for a session. Needs no login; is slowed.
    /// Answered by `session`, or by `choose` to a password that the host preset.
    Login(Login),
    /// End this session.
    /// Answered by `done`.
    Logout,
    /// Whether a page cookie is good.
    /// Answered by `page`.
    Page(PageAsk),
    /// What a link is for. Needs only the link's code.
    /// Answered by `link`.
    LinkOpen(LinkCode),
    /// Register a public key and end the link.
    /// Answered by `link_used`.
    LinkUse(LinkUse),
    /// The state of the one device a used link made.
    /// Answered by `link_state`.
    LinkWatch(LinkWatch),
    /// Set the password with a first-login or setup-link code.
    /// Answered by `session`.
    Welcome(Welcome),
    /// Push a document whenever it changes, until the login ends.
    /// Answered by `doc` with the watch's id, at once and again after each change.
    Watch(Read),
    /// Stop a watch.
    /// Answered by `done`.
    Unwatch(Unwatch),
    /// One document.
    /// Answered by `doc`.
    Read(Read),
    /// Change the state.
    /// Answered by `written`.
    Change(ChangeAsk),
    /// Change one's own password. Needs a session.
    /// Answered by `done`.
    SetPassword(NewPassword),
    /// Switch two-step codes on. Needs a session.
    /// Answered by `done`.
    SetTwoStep(TwoStepOn),
    /// Switch two-step codes off. Needs a fresh session.
    /// Answered by `done`.
    DropTwoStep(TwoStepOff),
    /// Look after a file found on the server.
    /// Answered by `written` with the network.
    Adopt(AdoptAsk),
    /// Take over an edit made outside.
    /// Answered by `written` with the network.
    Apply(FileSeen),
    /// Write the accepted file back over an edit made outside.
    /// Answered by `written` with the network.
    Undo(FileSeen),
    /// A fresh setup link for an admin: `wgrest setup-link [--admin <name>]`. The shell only.
    /// Answered by `written` with `admin`.
    AdminLink(Option<Name>),
    /// The password that `setup.conf` preset, which `wgrest init` hands over: an admin of this
    /// name where there is none. The shell only.
    /// Answered by `done`.
    PresetPassword(PresetAsk),
    /// Keep a risky change.
    /// Answered by `written`.
    Confirm(ConfirmAsk),
    /// Run the check.
    /// Answered by `check` as it stands then; progress is in `live.check`.
    Check(CheckAsk),
    /// One named repair.
    /// Answered by `written`.
    Fix(FixAsk),
    /// The sealed bundle. Needs a fresh session.
    /// Answered by `backup`.
    Backup(BackupAsk),
    /// Replace everything with a bundle. Needs a fresh session.
    /// Answered by `written` with `restored`.
    Restore(RestoreAsk),
    /// Check and install what lies in `incoming/`. Needs a fresh session.
    /// Answered by `done`; progress is in `live.job`.
    EngineInstall,
    /// Remove the engine. Needs a fresh session.
    /// Answered by `done`.
    EngineRemove,
    /// Pairing and linking.
    /// Answered by `pairing` to `pair`, `done` to `pair_end`, `written` to `link` and `unlink`.
    Forestvpn(ForestVpnAsk),
    /// Numbers for Prometheus. Needs a metrics token.
    /// Answered by `metrics`.
    Metrics,
    /// What web learned; shown as words, never acted on.
    /// Answered by `done`.
    WebReport(WebReport),
}

/// What `preset_password` gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresetAsk {
    /// The login name.
    pub name: Name,
    /// The password, in the open: the keeper stores only its hash.
    pub password: Secret,
}

/// One line from the keeper. A push that answers nothing has id 0.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    /// The id of the message.
    pub id: u64,
    /// The answer.
    pub reply: Answer,
}

impl Reply {
    /// Reads a line of the keeper's. All who read one do it here: the code that reads every
    /// document is some 350 kB, and each crate, and each kind of reader, would have its own.
    ///
    /// # Errors
    /// What is wrong with the line.
    pub fn read(line: &[u8]) -> serde_json::Result<Self> {
        serde_json::from_slice(line)
    }
}

/// What the keeper says.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    /// To `hello`.
    Hello(Hello),
    /// To `login` and `welcome`.
    Session(Session),
    /// To `login` with a password that the host preset: the code for `welcome`, once.
    Choose(Secret),
    /// To `page`.
    Page(bool),
    /// To `link_open`.
    Link(LinkInfo),
    /// To `link_use`.
    LinkUsed(LinkUsed),
    /// To `link_watch`.
    LinkState(LinkState),
    /// To `read`, and each push of a `watch`.
    Doc(Document),
    /// To a change.
    Written(Box<Written>),
    /// To `check`: the check as it stands.
    Check(Box<Check>),
    /// To `backup`.
    Backup(Secret),
    /// To `metrics`: Prometheus text.
    Metrics(String),
    /// To `pair`.
    Pairing(Pair),
    /// Done, with nothing to say.
    Done,
    /// Open these sockets; their handles come with this line.
    Listen(Listen),
    /// End now.
    Stop,
    /// Refused or not possible.
    Error(Problem),
}

/// What the server is, for web.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// The version.
    pub version: String,
    /// The target it was built for.
    pub build: String,
    /// The longest line it takes.
    pub max_line: u64,
    /// How the dashboard is served.
    pub certificate: Certificate,
}

/// A login that was accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// Sent as `Authorization: Bearer`.
    pub session: Secret,
    /// Goes into the cookie that opens the page's files and nothing else.
    pub cookie: Secret,
    /// Unix time it ends at the latest.
    pub until: u64,
}

/// What `/login` and `/links/welcome` answer. The page cookie of [`Session`] goes into its
/// header only, where no script sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SessionDoc {
    /// Sent as `Authorization: Bearer`.
    pub session: Secret,
    /// Unix time it ends at the latest.
    pub until: u64,
}

/// What `/login` answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(untagged)]
pub enum LoginDoc {
    /// Logged in.
    Session(SessionDoc),
    /// The password was preset by the host and has to be replaced first.
    Choose {
        /// The code for `/links/welcome`.
        choose: Secret,
    },
}

/// What an open link is for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LinkInfo {
    /// Its kind.
    pub kind: LinkKind,
    /// The device's or admin's name.
    pub name: Option<String>,
    /// Unix time it ends.
    pub until: u64,
}

/// The kinds of link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// Sets up one device.
    Device,
    /// The first login.
    Welcome,
    /// A new password.
    Password,
}

/// What the recipient's browser gets for its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LinkUsed {
    /// The device's file with a gap for the private key.
    pub file: DeviceFile,
    /// Asks for the state of this one device, for 24 h.
    pub watch: Secret,
}

/// What the setup page shows of its device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// No handshake yet.
    Waiting,
    /// Connected with a way out.
    Online,
    /// Connected without a way out.
    NoInternet,
}

/// The sockets and names for web. A later `listen` replaces the whole set: web takes the new
/// handles, then closes every listening socket it had before, one for an address that is listed
/// again included. Open connections stay; after a risky change web ends them as `confirm` says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listen {
    /// The address of each handle, in the order they are passed.
    pub sockets: Vec<std::net::SocketAddr>,
    /// The `Host` names that are answered beside any IP address and `localhost`.
    pub names: Vec<HostName>,
    /// How to serve.
    pub certificate: Certificate,
    /// The ranges of the networks: for connections from them web keeps some places free.
    pub inside: Vec<IpNet>,
    /// Whether web looks for a newer version, once a day. Without it web asks nobody.
    pub security_notice: bool,
}

/// Why something was not done, without a word of English.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Problem {
    /// What is wrong.
    pub code: Code,
    /// The field it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// What the sentence shows.
    #[serde(default, skip_serializing_if = "Values::is_empty")]
    pub values: Values,
}

impl From<Refusal> for Problem {
    fn from(refusal: Refusal) -> Self {
        Self {
            code: refusal.code,
            field: refusal.field.map(str::to_owned),
            values: refusal.values,
        }
    }
}

impl From<Code> for Problem {
    fn from(code: Code) -> Self {
        Refusal::from(code).into()
    }
}

#[cfg(test)]
mod tests;

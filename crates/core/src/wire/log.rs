//! The change log.

use serde::{Deserialize, Serialize};

use crate::model::DeviceId;

/// What a change did, in the log. No address is ever in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LogAction {
    /// A device was added.
    DeviceAdded,
    /// Its settings changed.
    DeviceEdited,
    /// It was paused.
    DevicePaused,
    /// It was resumed.
    DeviceResumed,
    /// It was removed.
    DeviceRemoved,
    /// It got a new key or link.
    DeviceReplaced,
    /// Its setup link was used.
    LinkUsed,
    /// Its setup link was made or cancelled.
    LinkChanged,
    /// Its end date passed.
    DeviceEnded,
    /// A network was added, changed, stopped, started or removed.
    NetworkChanged,
    /// A file was adopted, applied or undone.
    FileDecided,
    /// An exit was added, changed or removed.
    ExitChanged,
    /// Server settings changed.
    SettingsChanged,
    /// A password or two-step codes changed.
    LoginChanged,
    /// An admin was added or removed.
    AdminChanged,
    /// A token was made or removed.
    TokenChanged,
    /// A backup was restored.
    Restored,
    /// A backup was saved.
    BackedUp,
    /// The engine was installed or removed.
    EngineChanged,
    /// wgrest was upgraded or went back.
    Upgraded,
}

/// One line of the change log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    /// Unix time.
    pub at: u64,
    /// The admin or token, or `shell`; `wgrest` for what it did by itself.
    pub admin: String,
    /// What.
    pub action: LogAction,
    /// The device, by id only: a removed one has no name here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub device: Option<DeviceId>,
    /// The network, exit, admin or token it was about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

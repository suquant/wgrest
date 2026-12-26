//! What the messages carry, which is also what the routes take.

use serde::{Deserialize, Serialize};

use super::Job;
use crate::model::{Change, DeviceId, Hash, IfName, Name, Secret, TwoStep};
use crate::tunnel::PublicKey;

/// The body of `/login`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Login {
    /// The admin's name.
    pub name: String,
    /// The password.
    pub password: Secret,
    /// The two-step code, if it is on.
    #[serde(default)]
    pub code: Option<Secret>,
}

/// The page cookie that web received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageAsk {
    /// Its value.
    pub cookie: Secret,
}

/// The body of `/links/open`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct LinkCode {
    /// The code after `#` in the link.
    pub code: Secret,
}

/// The body of `/links/use`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct LinkUse {
    /// The link's code.
    pub code: Secret,
    /// The public half of the key the browser made.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: PublicKey,
}

/// The body of `/links/watch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct LinkWatch {
    /// The watch code that `/links/use` returned.
    pub watch: Secret,
}

/// The body of `/links/welcome`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Welcome {
    /// The first-login code.
    pub code: Secret,
    /// The admin's name.
    pub name: Name,
    /// The new password.
    pub password: Secret,
    /// Two-step codes from the start.
    #[serde(default)]
    pub two_step: Option<TwoStepOn>,
}

/// The body of `PUT /password`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewPassword {
    /// The present password.
    pub current: Secret,
    /// The new one.
    pub new: Secret,
}

/// The body of `PUT /two-step`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct TwoStepOn {
    /// The shared value the browser made.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub secret: TwoStep,
    /// A first code from it, to prove the app has it.
    pub code: Secret,
}

/// The body of `DELETE /two-step`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct TwoStepOff {
    /// A present code.
    pub code: Secret,
}

/// Which watch to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unwatch {
    /// The id of the `watch` message.
    pub id: u64,
}

/// Which document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Read {
    /// All settings.
    State,
    /// What moves.
    Live,
    /// A network's WireGuard file, keys hidden.
    NetworkFile(IfName),
    /// Files found or changed.
    Files,
    /// One of them.
    File(IfName),
    /// The change log.
    Log,
    /// Facts about ForestVPN's engine.
    Engine,
    /// A device's last 24 hours.
    Traffic(DeviceId),
    /// The places of ForestVPN.
    Locations,
    /// The check as text without keys, names or addresses.
    Report,
    /// A device's own file, without its private key.
    DeviceFile {
        /// Which device.
        device: DeviceId,
        /// For which kind of client.
        client: ClientKind,
    },
}

/// What a device's file is written for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// Any WireGuard app.
    #[default]
    Wireguard,
    /// A quantum client of fvpnq.
    Fvpnq,
}

/// A change and whether the shell or a token keeps it at once.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeAsk {
    /// The change.
    pub change: Change,
    /// Skip the 60 s clock: `--yes`, or `?confirm=now` with a token.
    #[serde(default)]
    pub confirm_now: bool,
}

/// The body of `POST /files/{name}/adopt`; the file is named by the address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AdoptBody {
    /// The commands the admin was shown and accepts as never run.
    pub seen_commands: Vec<String>,
}

/// The body of `POST /files/{name}/apply` and `/undo`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SeenBody {
    /// SHA-256 of the text the admin was shown.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub seen: Hash,
}

/// The `?name=` of `PUT /engine/file`: which of the three files of a release the body is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum EngineFile {
    /// `release.json`.
    Manifest,
    /// `release.json.sig`.
    Signature,
    /// The archive for this machine.
    Archive,
}

/// What `adopt` asks of the keeper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdoptAsk {
    /// The network's name.
    pub file: IfName,
    /// The commands the admin was shown and accepts as never run.
    pub seen_commands: Vec<String>,
    /// As in [`ChangeAsk`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirm_now: bool,
}

/// What `apply` and `undo` ask of the keeper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSeen {
    /// The network's name.
    pub file: IfName,
    /// SHA-256 of the text the admin was shown.
    pub seen: Hash,
    /// As in [`ChangeAsk`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirm_now: bool,
}

/// The body of `POST /confirm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ConfirmAsk {
    /// The change's number.
    pub id: u64,
}

/// The body of `POST /check`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CheckAsk {
    /// Start from this device.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub device: Option<DeviceId>,
}

/// The body of `POST /check/fix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct FixAsk {
    /// What to repair.
    pub step: FixStep,
}

/// The repairs that exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum FixStep {
    /// Start the engine again.
    Engine,
    /// Switch forwarding on.
    Forwarding,
    /// Add our rules to the other firewall.
    OtherFirewalls,
    /// Put the NAT rule back.
    Nat,
    /// Lower the MTU.
    Mtu,
}

/// The body of `POST /backup`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct BackupAsk {
    /// At least 12 characters. None, which only the shell may send, gives an open bundle.
    #[serde(default)]
    pub passphrase: Option<Secret>,
}

/// The body of `POST /restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct RestoreAsk {
    /// The passphrase of a sealed file.
    #[serde(default)]
    pub passphrase: Option<Secret>,
    /// The file's text.
    pub file: Secret,
    /// Skip the 60 s clock, from the shell.
    #[serde(default)]
    pub confirm_now: bool,
}

/// The calls of the ForestVPN exit that are not changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForestVpnAsk {
    /// Start pairing and get a code.
    Pair,
    /// Give up pairing.
    PairEnd,
    /// Link with an account number; only over HTTPS, never logged.
    Link(Secret),
    /// Sign out; its devices move to Direct.
    Unlink,
}

/// What web tells the keeper about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebReport {
    /// The certificate it serves.
    pub certificate: Option<CertificateState>,
    /// A newer version it saw.
    pub newer_version: Option<String>,
    /// How far a download is.
    pub download: Option<Job>,
}

/// The certificate that is served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CertificateState {
    /// SHA-256 fingerprint as browsers show it.
    pub fingerprint: String,
    /// Unix time it ends.
    pub until: u64,
}

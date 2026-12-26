//! Exits other than Direct.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::{DeviceId, ExitId, ExitNumber, Location, Name, Secret};
use crate::tunnel::{IpNet, PublicKey, SecretKey};

/// What devices get when their exit does not answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum WhenDown {
    /// No internet until it is back.
    #[default]
    Block,
    /// The server's own address.
    Direct,
}

/// An exit other than Direct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exit {
    /// A provider's WireGuard file.
    File {
        /// Its number and routing table.
        number: ExitNumber,
        /// Its name.
        name: Name,
        /// What happens when it does not answer.
        when_down: WhenDown,
        /// What the file said.
        file: ProviderFile,
    },
    /// ForestVPN.
    ForestVpn {
        /// The chosen place.
        location: Location,
        /// What happens when it does not answer.
        when_down: WhenDown,
    },
}

impl Exit {
    /// The id that devices refer to.
    pub fn id(&self) -> ExitId {
        match self {
            Self::File { number, .. } => ExitId::File(*number),
            Self::ForestVpn { .. } => ExitId::ForestVpn,
        }
    }
}

/// A provider's file as far as it is used; its commands are never kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderFile {
    /// The private key in the file.
    pub key: SecretKey,
    /// The addresses of the interface.
    pub addresses: Vec<IpNet>,
    /// The first IPv4 resolver of the file.
    pub dns: Option<Ipv4Addr>,
    /// The file's MTU.
    pub mtu: Option<u16>,
    /// The provider's servers; one of them takes `0.0.0.0/0`.
    pub peers: Vec<ProviderPeer>,
    /// The commands that were left out, by their keys, such as `PostUp`.
    pub left_out: Vec<String>,
}

/// A server of a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderPeer {
    /// Its public key.
    pub public: PublicKey,
    /// The shared key.
    pub shared: Option<SecretKey>,
    /// `host:port`, resolved when used.
    pub endpoint: String,
    /// What is sent to it.
    pub allowed: Vec<IpNet>,
    /// Seconds between keepalives; 0 is none.
    pub keepalive: u16,
}

/// A new exit: what `POST /exits` or `POST /exits/forestvpn` gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum NewExit {
    /// A provider's file.
    File(NewFileExit),
    /// ForestVPN.
    #[serde(rename = "forestvpn")]
    ForestVpn(NewForestVpnExit),
}

/// The body of `POST /exits`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewFileExit {
    /// Its name.
    pub name: Name,
    /// The file's text.
    pub file: Secret,
    /// What happens when it does not answer.
    pub when_down: WhenDown,
    /// The devices that move to it.
    pub devices: Vec<DeviceId>,
}

/// The body of `POST /exits/forestvpn`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewForestVpnExit {
    /// The place.
    pub location: Location,
    /// What happens when it does not answer.
    pub when_down: WhenDown,
    /// The devices that move to it.
    pub devices: Vec<DeviceId>,
    /// The admin was told that this may spend a Free connection.
    #[serde(default)]
    pub spend_connection: bool,
}

/// What a `PATCH` of an exit gives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default, deny_unknown_fields)]
pub struct ExitEdit {
    /// A new name, for a file's exit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<Name>,
    /// A new file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<Secret>,
    /// What happens when it does not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub when_down: Option<WhenDown>,
    /// Exactly the devices that use it from now on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<DeviceId>>,
    /// A new place, for ForestVPN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
    /// The admin was told that this may spend a Free connection.
    pub spend_connection: bool,
}

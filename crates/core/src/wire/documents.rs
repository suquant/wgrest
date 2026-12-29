//! The documents of the API. None holds a private key of the server, a shared key, a password
//! hash or a provider's key: there is no field for them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use super::{CertificateState, Confirm, FaultDoc, FoundDoc, Live, LogEntry, Problem, Tier};
use crate::code::Code;
use crate::model::{
    Access, Certificate, DeviceDns, DeviceId, EngineKind, ExitId, ExitRef, Hash, HostFile,
    HostName, IfName, LanMode, Location, Name, OtherFirewalls, Reachable, Revision, Secret,
    ServerDns, TokenKind, WhenDown,
};
use crate::tunnel::{IpNet, PublicKey};

/// `GET /state`: all settings. It changes only when somebody changes something.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StateDoc {
    /// Equal state, equal revision.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub revision: Revision,
    /// Settings of the server.
    pub server: ServerDoc,
    /// Who can log in.
    pub admins: Vec<AdminDoc>,
    /// Programs that can log in.
    pub tokens: Vec<TokenDoc>,
    /// The networks.
    pub networks: Vec<NetworkDoc>,
    /// The devices of all networks.
    pub devices: Vec<DeviceDoc>,
    /// The exits other than Direct.
    pub exits: Vec<ExitDoc>,
    /// The switch for the ForestVPN apps.
    pub apps: AppsFacts,
}

/// `state.apps`: whether the switch can be had and how it stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AppsFacts {
    /// This machine can do it.
    pub possible: bool,
    /// It is switched on.
    pub on: bool,
    /// The server's host name, which the app shows.
    pub host_name: String,
}

/// How the switch for the ForestVPN apps stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AppsState {
    /// The engine is connecting.
    Connecting,
    /// Somebody has to allow this server in the app.
    Waiting,
    /// The apps can pick this server.
    On,
    /// ForestVPN has not answered for a while.
    NoAnswer,
    /// It cannot be an exit; `reason` says why.
    Refused,
    /// This server is not on the account.
    Unlinked,
}

/// `live.apps`: null while the switch is off. It never names another device of the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AppsLive {
    /// Its state.
    pub state: AppsState,
    /// Only with `refused`: `exit_limit`, `refused_in_app` or `not_possible_here`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Code>,
    /// The account's own devices on it now; 0 unless on.
    pub using: u16,
    /// Only with `no_answer`: unix time it began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// This server's own name in the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The server's settings and what it is.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ServerDoc {
    /// The tag a `PATCH /settings` is based on.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub etag: Revision,
    /// What devices dial.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub address: Option<HostName>,
    /// Where the dashboard listens.
    pub listen: String,
    /// Who it answers.
    pub reachable: Reachable,
    /// How it is served.
    pub certificate: Certificate,
    /// What web says of the certificate.
    pub served: Option<CertificateState>,
    /// The resolver of devices that choose none.
    pub dns: ServerDns,
    /// Whether devices get IPv6, as it is set.
    pub ipv6: bool,
    /// This machine's kernel has no IPv6, so devices get none whatever `ipv6` says.
    // A keeper of 3.1.1 does not send it.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = true))]
    pub no_ipv6: bool,
    /// The exit of new devices.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub new_device_exit: ExitRef,
    /// Whether ForestVPN is left out.
    pub hide_forestvpn: bool,
    /// What is done about Docker, ufw and firewalld.
    pub other_firewalls: OtherFirewalls,
    /// The address the server's own traffic leaves from, if it is known.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub leaves_from: Option<IpAddr>,
    /// The server's address in its LAN.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub lan_address: Option<IpAddr>,
    /// The server runs in a container.
    pub container: bool,
    /// The server is an OpenWrt router.
    pub openwrt: bool,
    /// Whether a newer version is looked for.
    pub security_notice: bool,
    /// This version.
    pub version: String,
    /// Unix time this version was installed.
    pub installed: u64,
    /// A newer one, if it was looked for.
    pub newer_version: Option<String>,
    /// The hosting company's file.
    pub host: HostFile,
}

/// An admin without a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AdminDoc {
    /// The login name.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub name: Name,
    /// Whether two-step codes are on.
    pub two_step: bool,
    /// Whether the first login is still open.
    pub invited: bool,
}

/// A token without its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct TokenDoc {
    /// Its name.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub name: Name,
    /// What it may do.
    pub kind: TokenKind,
    /// Unix time it was made.
    pub made: u64,
}

/// A network without its private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetworkDoc {
    /// Its name.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub name: IfName,
    /// The tag a `PATCH` is based on.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub etag: Revision,
    /// What the page calls it.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub title: Option<Name>,
    /// The server's public key.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub public_key: PublicKey,
    /// The UDP port.
    pub port: u16,
    /// The IPv4 address and range.
    pub address4: IpNet,
    /// The IPv6 address and range.
    pub address6: Option<IpNet>,
    /// The MTU in use.
    pub mtu: u16,
    /// How devices reach the LAN.
    pub lan: LanMode,
    /// Who runs it.
    pub engine: EngineKind,
    /// Stopped by an admin.
    pub stopped: bool,
}

/// Whether a device may connect. Only a device that has a key shows one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdmissionDoc {
    /// It may.
    Active {
        /// Its public key.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        public_key: PublicKey,
    },
    /// An admin stopped it.
    Paused {
        /// Its public key.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        public_key: PublicKey,
        /// Unix time of the pause.
        since: u64,
    },
    /// Its end date passed.
    Ended {
        /// Its public key.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        public_key: PublicKey,
        /// Unix time it ended.
        since: u64,
    },
    /// It has no key yet.
    Waiting {
        /// Unix time the open link ends; none if there is no link.
        link_until: Option<u64>,
    },
}

/// A device's settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceDoc {
    /// Its id.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: DeviceId,
    /// The tag a `PATCH` is based on.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub etag: Revision,
    /// Its network.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub network: IfName,
    /// Its name.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub name: Name,
    /// The person.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub person: Option<Name>,
    /// Free text.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub note: Option<Name>,
    /// What it sends into the tunnel.
    pub access: Access,
    /// Its resolver.
    pub dns: DeviceDns,
    /// Its exit.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub exit: ExitRef,
    /// Unix time it ends.
    pub ends: Option<u64>,
    /// Whether it may connect.
    #[serde(flatten)]
    pub admission: AdmissionDoc,
    /// Its IPv4 address in the tunnel.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub address4: Option<Ipv4Addr>,
    /// Its IPv6 address in the tunnel.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub address6: Option<Ipv6Addr>,
    /// The networks behind a site.
    pub site_lan: Vec<IpNet>,
}

/// An exit without its keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ExitDoc {
    /// Its id.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: ExitId,
    /// The tag a `PATCH` is based on.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub etag: Revision,
    /// Its name; none for ForestVPN.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub name: Option<Name>,
    /// What happens when it does not answer.
    pub when_down: WhenDown,
    /// The chosen ForestVPN place.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub location: Option<Location>,
    /// The resolver asked through it.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub resolver: Ipv4Addr,
    /// Whether it carries IPv6.
    pub ipv6: bool,
}

/// The place of the private key in a device's file.
pub const KEY_GAP: &str = "<private key>";

/// A device's own file. The server writes all of it but the private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceFile {
    /// The text with [`KEY_GAP`] once, for the browser or shell that made the key.
    pub file: Secret,
}

/// Facts about ForestVPN's engine, shown before anything is fetched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EngineDoc {
    /// Who makes it.
    pub publisher: String,
    /// The text of its licence; empty until the file that carries it is here.
    pub licence: String,
    /// What it contacts.
    pub contacts: Vec<String>,
    /// Where it comes from.
    pub url: Option<String>,
    /// The version on offer.
    pub version: Option<String>,
    /// Its size in bytes.
    pub size: Option<u64>,
    /// Its SHA-256.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub sha256: Option<Hash>,
    /// The version that is installed.
    pub installed: Option<String>,
    /// Whether this build downloads.
    pub downloads: bool,
    /// Whether there is one for this machine.
    pub available: bool,
}

/// One hour of a device's traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Hour {
    /// Unix time the hour starts.
    pub at: u64,
    /// Bytes to the device.
    pub down: u64,
    /// Bytes from it.
    pub up: u64,
}

/// A place ForestVPN offers to this plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LocationDoc {
    /// Its id.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: Location,
    /// The city.
    pub city: String,
    /// The country.
    pub country: String,
    /// The plan it needs.
    pub min_tier: Tier,
    /// Not for this plan.
    pub locked: bool,
}

/// What `read` and each push of a `watch` give.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Document {
    /// All settings.
    State(Box<StateDoc>),
    /// What moves.
    Live(Box<Live>),
    /// A network's file, keys hidden.
    NetworkFile(String),
    /// Files found or changed.
    Files(Vec<FoundDoc>),
    /// One of them.
    File(Box<FoundDoc>),
    /// The change log, newest first.
    Log(Vec<LogEntry>),
    /// Facts about the engine.
    Engine(EngineDoc),
    /// 24 hours, by hour.
    Traffic(Vec<Hour>),
    /// ForestVPN's places.
    Locations(Vec<LocationDoc>),
    /// The check as text.
    Report(String),
    /// A device's own file.
    DeviceFile(DeviceFile),
}

/// The answer to a change: it comes after the kernel was read back and the state saved.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Written {
    /// The revision now.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub revision: Revision,
    /// Set for a risky change, which is not saved yet.
    pub confirm: Option<Confirm>,
    /// Faults the change met; it is saved all the same.
    pub faults: Vec<FaultDoc>,
    /// The object that was written.
    #[serde(flatten)]
    pub object: Option<WrittenObject>,
}

/// The object of a write.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum WrittenObject {
    /// A device that was added, edited or replaced.
    Device {
        /// Its settings.
        device: Box<DeviceDoc>,
        /// The text of its file, when a key was given, with [`KEY_GAP`] for the private key.
        file: Option<Secret>,
        /// The code of its new setup link, shown once.
        link: Option<Secret>,
        /// It has to scan a new code.
        new_code_needed: bool,
    },
    /// A network.
    Network(Box<NetworkDoc>),
    /// An exit.
    Exit {
        /// Its settings.
        exit: ExitDoc,
        /// What to tell: commands left out, or no answer yet.
        notes: Vec<Problem>,
    },
    /// The server's settings.
    Server(Box<ServerDoc>),
    /// The switch for the ForestVPN apps; null once it is off.
    Apps(Option<AppsLive>),
    /// What a restore brought.
    Restored {
        /// How many devices.
        devices: u32,
        /// The address they dial.
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        address: Option<HostName>,
        /// The commands that were left out.
        left_out: Vec<String>,
    },
    /// A new admin and the code of the first login, shown once.
    Admin {
        /// The name.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        name: Name,
        /// The link's code.
        link: Secret,
    },
    /// A new token, shown once.
    Token {
        /// The name.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        name: Name,
        /// The token.
        token: Secret,
    },
}

//! Every way the state can change. Variants marked `skip` are made by the keeper from checked
//! material (a hash, a file it read, a clock); no message can carry one.

use std::net::Ipv4Addr;

use serde::{Deserialize, Deserializer, Serialize};

use super::{
    Access, Bundle, Certificate, DeviceDns, DeviceId, EngineKind, Etag, ExitEdit, ExitId, ExitRef,
    FoundFile, Hash, HostName, IfName, LanMode, LinkHash, Name, NewExit, OtherFirewalls,
    PasswordHash, Reachable, ServerDns, Setup, TokenKind, TwoStep,
};
use crate::code::{Code, Values};
use crate::tunnel::{IpNet, PublicKey};

/// The public key that a setup link's recipient made.
pub type NewKey = PublicKey;

/// A change to the state, as `change()` and `write()` take it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// A new device.
    AddDevice(NewDevice),
    /// New settings for a device.
    EditDevice {
        /// Which device.
        id: DeviceId,
        /// What the edit is based on.
        etag: Etag,
        /// The fields to change.
        edit: DeviceEdit,
    },
    /// Stop a device or a person's devices.
    Pause(Who),
    /// Let them in again.
    Resume(Who),
    /// Delete them.
    Remove(Who),
    /// A new key or link; the old key is dead.
    Replace {
        /// Which device.
        id: DeviceId,
        /// The new way in.
        key: KeyOrLink,
    },
    /// A setup link is used.
    #[serde(skip)]
    UseLink {
        /// SHA-256 of the link's code.
        code: LinkHash,
        /// The key the recipient's browser made.
        key: NewKey,
    },
    /// A new setup link for a device that waits.
    NewLink(DeviceId),
    /// Cancel an open setup link.
    CancelLink(DeviceId),
    /// Devices whose end date passed.
    #[serde(skip)]
    End(Vec<DeviceId>),
    /// A new network.
    AddNetwork(NewNetwork),
    /// New settings for a network.
    EditNetwork {
        /// Which network.
        name: IfName,
        /// What the edit is based on.
        etag: Etag,
        /// The fields to change.
        edit: NetworkEdit,
    },
    /// Delete a network.
    RemoveNetwork(IfName),
    /// Take a network down.
    Stop(IfName),
    /// Bring it up.
    Start(IfName),
    /// Look after a file found on the server.
    #[serde(skip)]
    Adopt {
        /// The network's name.
        file: IfName,
        /// What the keeper read there.
        found: FoundFile,
    },
    /// A new exit.
    AddExit(NewExit),
    /// New settings for an exit.
    EditExit {
        /// Which exit.
        id: ExitId,
        /// What the edit is based on.
        etag: Etag,
        /// The fields to change.
        edit: ExitEdit,
    },
    /// Delete an exit; its devices move to Direct.
    RemoveExit(ExitId),
    /// Turns "Use this server from the ForestVPN app" on or off. Repeating it changes
    /// nothing, and it is never risky.
    #[serde(rename = "forestvpn_apps")]
    ForestVpnApps {
        /// On or off.
        on: bool,
        /// The admin was told that this may spend a Free connection; counts only for on.
        #[serde(default)]
        spend_connection: bool,
    },
    /// New settings for the server.
    EditSettings {
        /// What the edit is based on.
        etag: Etag,
        /// The fields to change.
        edit: SettingsEdit,
    },
    /// A new password.
    #[serde(skip)]
    SetPassword {
        /// Whose.
        admin: String,
        /// The stored form.
        hash: PasswordHash,
    },
    /// Two-step codes on or off.
    #[serde(skip)]
    SetTwoStep {
        /// Whose.
        admin: String,
        /// The shared value; none is off.
        set: Option<TwoStep>,
    },
    /// A new admin, who gets a first-login link.
    AddAdmin(NewAdmin),
    /// Delete an admin.
    RemoveAdmin(String),
    /// A new token.
    AddToken(NewToken),
    /// Delete a token.
    RemoveToken(String),
    /// Take over an edit made outside.
    #[serde(skip)]
    Apply {
        /// The network's name.
        file: IfName,
        /// What the keeper read there.
        found: FoundFile,
        /// SHA-256 of the text the admin was shown.
        seen: Hash,
    },
    /// Write the accepted file back over an outside edit. Asked for with `undo`.
    #[serde(skip)]
    Undo {
        /// The network's name.
        file: IfName,
        /// SHA-256 of the text the admin was shown.
        seen: Hash,
    },
    /// Replace everything with an opened backup.
    #[serde(skip)]
    Restore {
        /// The files of the backup.
        bundle: Box<Bundle>,
        /// Keep the commands in them. True only from the root shell: from the page a command
        /// that is not already on this disk is left out. The way in does not say this, since
        /// loopback and a proxy count as local too.
        commands: bool,
    },
    /// A setup link for an admin: the first login, or a new password.
    #[serde(skip)]
    AdminLink {
        /// Whose; none is the first login, or the only admin.
        admin: Option<Name>,
        /// The link's hash and end.
        setup: Setup,
    },
    /// The first-login link is used.
    #[serde(skip)]
    Welcome {
        /// SHA-256 of the link's code.
        code: LinkHash,
        /// The admin's name, as typed now.
        name: Name,
        /// The stored password.
        password: PasswordHash,
        /// Set if two-step codes are on from the start.
        two_step: Option<TwoStep>,
    },
    /// An admin with the password that the host preset.
    #[serde(skip)]
    PresetAdmin {
        /// The login name.
        name: Name,
        /// The stored password.
        password: PasswordHash,
        /// Unix time after which it is dead.
        until: u64,
    },
    /// Devices that connected since the server's address or port changed: the mark that their
    /// file has the old one goes.
    #[serde(skip)]
    NewAddressSeen(Vec<DeviceId>),
    /// The release number of an engine that was installed; an older one is refused from then on.
    #[serde(skip)]
    EngineSeq(u64),
}

/// One device, or all devices of a person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// This device.
    Device(DeviceId),
    /// Every device of this person.
    Person(String),
}

/// Why a change is refused: the caller's fault, answered with a 4xx.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// What is wrong.
    pub code: Code,
    /// The field it is about.
    pub field: Option<&'static str>,
    /// What the sentence shows.
    pub values: Values,
}

impl From<Code> for Refusal {
    fn from(code: Code) -> Self {
        Self {
            code,
            field: None,
            values: Values::new(),
        }
    }
}

/// How a new or replaced device gets its key: `public_key` or `link: true`, never both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "KeyFields", into = "KeyFields")]
pub enum KeyOrLink {
    /// The key is made already; this is its public half.
    Key(PublicKey),
    /// The recipient makes it through a setup link.
    Link,
}

/// The two fields of [`KeyOrLink`] as the API has them.
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeyFields {
    /// The device's public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PublicKey>,
    /// True to get a setup link instead.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub link: bool,
}

impl TryFrom<KeyFields> for KeyOrLink {
    type Error = Code;
    fn try_from(fields: KeyFields) -> Result<Self, Code> {
        match (fields.public_key, fields.link) {
            (Some(key), false) => Ok(Self::Key(key)),
            (None, true) => Ok(Self::Link),
            _ => Err(Code::KeyInvalid),
        }
    }
}

impl From<KeyOrLink> for KeyFields {
    fn from(key: KeyOrLink) -> Self {
        match key {
            KeyOrLink::Key(key) => Self {
                public_key: Some(key),
                link: false,
            },
            KeyOrLink::Link => Self {
                public_key: None,
                link: true,
            },
        }
    }
}

#[cfg(feature = "openapi")]
impl utoipa::PartialSchema for KeyOrLink {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        <KeyFields as utoipa::PartialSchema>::schema()
    }
}
#[cfg(feature = "openapi")]
impl utoipa::ToSchema for KeyOrLink {}

/// What `POST /devices` gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NewDevice {
    /// Its name.
    pub name: Name,
    /// Its network; none is the first.
    #[serde(default)]
    pub network: Option<IfName>,
    /// The person it belongs to.
    #[serde(default)]
    pub person: Option<Name>,
    /// Free text.
    #[serde(default)]
    pub note: Option<Name>,
    /// What it sends into the tunnel.
    #[serde(default)]
    pub access: Access,
    /// Its resolver.
    #[serde(default)]
    pub dns: DeviceDns,
    /// Its exit; none is the server's choice for new devices.
    #[serde(default)]
    pub exit: Option<ExitRef>,
    /// Unix time it ends.
    #[serde(default)]
    pub ends: Option<u64>,
    /// The networks behind it, for a site.
    #[serde(default)]
    pub site_lan: Vec<IpNet>,
    /// `public_key` or `link`.
    #[serde(flatten)]
    pub key: KeyOrLink,
}

// A field that is absent stays; `null` clears it.
fn given<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// What `PATCH /devices/{id}` gives: an absent field stays as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default, deny_unknown_fields)]
pub struct DeviceEdit {
    /// A new name.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub name: Option<Name>,
    /// A new person; `null` is none.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub person: Option<Option<Name>>,
    /// A new note; `null` is none.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub note: Option<Option<Name>>,
    /// New access.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub access: Option<Access>,
    /// A new resolver.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub dns: Option<DeviceDns>,
    /// A new exit.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub exit: Option<ExitRef>,
    /// A new end date; `null` is none.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub ends: Option<Option<u64>>,
    /// New networks behind it.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub site_lan: Option<Vec<IpNet>>,
    /// A new IPv4 address in the tunnel.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub address: Option<Ipv4Addr>,
}

/// What `POST /networks` gives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default, deny_unknown_fields)]
pub struct NewNetwork {
    /// What the page calls it.
    pub title: Option<Name>,
    /// Its port; none picks a free one.
    pub port: Option<u16>,
    /// Its IPv4 range; none picks a free one.
    pub range: Option<IpNet>,
    /// Its MTU.
    pub mtu: Option<u16>,
    /// How its devices reach the LAN.
    pub lan: LanMode,
    /// Who runs it.
    pub engine: EngineKind,
}

/// What `PATCH /networks/{name}` gives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default, deny_unknown_fields)]
pub struct NetworkEdit {
    /// A new title; `null` is none.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub title: Option<Option<Name>>,
    /// A new port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// A new range.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<IpNet>,
    /// A new MTU; `null` is the usual one.
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "given")]
    pub mtu: Option<Option<u16>>,
    /// A new LAN mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lan: Option<LanMode>,
    /// A new engine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineKind>,
}

/// What `PATCH /settings` and `POST /certificate` give.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default, deny_unknown_fields)]
pub struct SettingsEdit {
    /// What devices dial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<HostName>,
    /// Where the dashboard listens.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub listen: Option<std::net::SocketAddr>,
    /// Who the dashboard answers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachable: Option<Reachable>,
    /// How it is served.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Certificate>,
    /// The server's resolver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<ServerDns>,
    /// Whether devices get IPv6.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    /// The exit of new devices.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_device_exit: Option<ExitRef>,
    /// Whether ForestVPN is left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hide_forestvpn: Option<bool>,
    /// Whether a newer version is looked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_notice: Option<bool>,
    /// What is done about Docker, ufw and firewalld.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_firewalls: Option<OtherFirewalls>,
}

/// What `POST /admins` gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewAdmin {
    /// The login name.
    pub name: Name,
}

/// What `POST /tokens` gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NewToken {
    /// Its name.
    pub name: Name,
    /// What it may do.
    pub kind: TokenKind,
}

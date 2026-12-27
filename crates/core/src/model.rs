//! The state: what the files say. None of it is serialised for a reply; `wire` has the documents,
//! which hold no private key and no hash.
#![deny(missing_docs)]

use std::net::{Ipv4Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::code::Code;
use crate::tunnel::{IpNet, PublicKey, SecretKey};

mod bundle;
mod change;
mod exit;
mod text;

pub use bundle::*;
pub use change::*;
pub use exit::*;
pub use text::*;

/// Everything that is configured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Settings of the server.
    pub server: Server,
    /// Who can log in.
    pub admins: Vec<Admin>,
    /// Programs that can log in.
    pub tokens: Vec<Token>,
    /// The WireGuard interfaces with their devices.
    pub networks: Vec<Network>,
    /// The exits other than Direct.
    pub exits: Vec<Exit>,
}

impl State {
    /// Nobody has chosen a password of their own yet: the host may preset one.
    pub fn unclaimed(&self) -> bool {
        let chosen = |a: &Admin| matches!(a.login, AdminLogin::Active { .. });
        !self.admins.iter().any(chosen)
    }
}

/// The `[Server]` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    /// What devices dial; none until it is known.
    pub address: Option<HostName>,
    /// Where the dashboard listens.
    pub listen: SocketAddr,
    /// Who the dashboard answers.
    pub reachable: Reachable,
    /// How the dashboard is served.
    pub certificate: Certificate,
    /// The resolver of devices that choose none.
    pub dns: ServerDns,
    /// Whether devices get IPv6.
    pub ipv6: bool,
    /// The exit of a new device.
    pub new_device_exit: ExitRef,
    /// What is done about Docker, ufw and firewalld.
    pub other_firewalls: OtherFirewalls,
    /// Whether the page leaves ForestVPN out.
    pub hide_forestvpn: bool,
    /// `ForestVPNApps = on`: the account's ForestVPN apps may use this server.
    pub forestvpn_apps: bool,
    /// Whether a newer version is looked for once a day.
    pub security_notice: bool,
    /// Whether there is a dashboard at all.
    pub web: bool,
    /// The highest engine release ever installed; an older one is refused.
    pub engine_seq: u64,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            address: None,
            listen: SocketAddr::from(([0u16; 8], 443)),
            reachable: Reachable::Anywhere,
            certificate: Certificate::Own,
            dns: ServerDns::Address(Ipv4Addr::new(9, 9, 9, 9)),
            ipv6: true,
            new_device_exit: ExitRef::Direct,
            other_firewalls: OtherFirewalls::Ask,
            hide_forestvpn: false,
            forestvpn_apps: false,
            security_notice: false,
            web: true,
            engine_seq: 0,
        }
    }
}

/// Who the dashboard answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Reachable {
    /// Any address.
    Anywhere,
    /// Only devices of the VPN and the machine itself.
    Vpn,
}

/// How the dashboard is served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Certificate {
    /// HTTPS with the server's own certificate. The build for OpenWrt has no TLS: there it is
    /// plain HTTP, on the sockets that the keeper chose for that, with no proxy in front.
    Own,
    /// HTTPS with a certificate from Let's Encrypt for this name or address.
    LetsEncrypt(HostName),
    /// Plain HTTP on loopback for the proxy of this name.
    Off(HostName),
    /// Served as `Own`, for a proxy in another container or machine.
    Proxy {
        /// The page's name at the proxy.
        name: HostName,
        /// Where the proxy connects from; whoever is in it is believed about addresses.
        from: IpNet,
    },
}

/// The resolver of devices that choose none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ServerDns {
    /// A resolver on this machine: questions are not rewritten.
    Server,
    /// This one address.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    Address(Ipv4Addr),
}

/// What is done about another firewall that drops the traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OtherFirewalls {
    /// Say so and ask.
    Ask,
    /// Add our rules and keep them.
    Manage,
}

/// Somebody who can log in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admin {
    /// The login name, compared without case.
    pub name: Name,
    /// How this admin gets in.
    pub login: AdminLogin,
}

/// How an admin gets in. There is no admin without a way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminLogin {
    /// Has a first-login link and no password yet.
    Invited(Setup),
    /// Has the password that the host preset. It opens no session: the first login with it
    /// gets the code of a first-login link, which takes its place here.
    Preset {
        /// The stored password.
        password: PasswordHash,
        /// Unix time after which it is dead.
        until: u64,
    },
    /// Has a password.
    Active {
        /// The stored password.
        password: PasswordHash,
        /// Set when two-step codes are on.
        two_step: Option<TwoStep>,
        /// An open link that sets a new password.
        reset: Option<Setup>,
    },
}

/// An open one-use link; only the hash of its code is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    /// SHA-256 of the code.
    pub hash: Hash,
    /// Unix time after which it is dead.
    pub until: u64,
}

/// A stored password: PBKDF2-HMAC-SHA-256, written `pbkdf2-sha256$rounds$salt$hash` in hex.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash {
    /// Rounds of the derivation, 100,000 to 10,000,000.
    pub rounds: u32,
    /// Random salt.
    pub salt: [u8; 16],
    /// The derived value.
    pub hash: [u8; 32],
}

impl std::fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

impl std::str::FromStr for PasswordHash {
    type Err = Code;
    fn from_str(text: &str) -> Result<Self, Code> {
        let mut parts = text.split('$');
        let mut next = || parts.next().ok_or(Code::BadRequest);
        let method = next()?;
        let rounds: u32 = next()?.parse().map_err(|_| Code::BadRequest)?;
        let salt = text::unhex(next()?)?;
        let hash = text::unhex(next()?)?;
        // Every login takes as long as the slowest: without an end one line could shut all out.
        let rounds_fit = (100_000..=10_000_000).contains(&rounds);
        if method != "pbkdf2-sha256" || !rounds_fit || parts.next().is_some() {
            return Err(Code::BadRequest);
        }
        Ok(Self { rounds, salt, hash })
    }
}

impl PasswordHash {
    /// The line that is stored.
    pub fn to_stored(&self) -> String {
        let (salt, hash) = (text::hex(&self.salt), text::hex(&self.hash));
        format!("pbkdf2-sha256${}${salt}${hash}", self.rounds)
    }
}

/// What a token may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// What an admin may, except what needs a fresh login.
    All,
    /// `/metrics` and nothing else.
    Metrics,
}

/// A login of a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Its name.
    pub name: Name,
    /// What it may do.
    pub kind: TokenKind,
    /// SHA-256 of the token.
    pub hash: Hash,
    /// Unix time it was made.
    pub made: u64,
}

/// The program that runs a network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    /// WireGuard in the kernel.
    #[default]
    Wireguard,
    /// ForestVPN's engine.
    Fvpnq,
}

/// How devices reach the server's LAN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LanMode {
    /// The LAN sees the server's address.
    #[default]
    Nat,
    /// The LAN sees each device's own address.
    Routed,
}

/// What had started a network's file before wgrest looked after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StartedBy {
    /// `wg-quick@`, which uninstall switches on again.
    WgQuick,
    /// Nothing, or wgrest made the file.
    #[default]
    Nothing,
}

/// One WireGuard interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// Its interface and file name.
    pub name: IfName,
    /// What the page calls it.
    pub title: Option<Name>,
    /// The server's private key.
    pub key: SecretKey,
    /// The UDP port.
    pub port: u16,
    /// The server's IPv4 address with the range's length.
    pub address4: IpNet,
    /// The server's IPv6 address with the range's length.
    pub address6: Option<IpNet>,
    /// The MTU if it is not the usual one.
    pub mtu: Option<u16>,
    /// Who runs it.
    pub engine: EngineKind,
    /// How its devices reach the LAN.
    pub lan: LanMode,
    /// Stopped by an admin.
    pub stopped: bool,
    /// What started the file before.
    pub adopted: StartedBy,
    /// False if the file says `Table` off or a number: no routes are made from it.
    pub routes: bool,
    /// Its devices.
    pub devices: Vec<Device>,
}

/// One phone, laptop or box with its own key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Stays the same for the device's life.
    pub id: DeviceId,
    /// Its name.
    pub name: Name,
    /// The person it belongs to.
    pub person: Option<Name>,
    /// Free text.
    pub note: Option<Name>,
    /// What its own file sends into the tunnel.
    pub access: Access,
    /// Its resolver.
    pub dns: DeviceDns,
    /// Where its internet traffic leaves.
    pub exit: ExitRef,
    /// Unix time from which it no longer works.
    pub ends: Option<u64>,
    /// Its IPv4 address in the tunnel; an adopted entry may have none.
    pub address4: Option<Ipv4Addr>,
    /// Its IPv6 address in the tunnel.
    pub address6: Option<std::net::Ipv6Addr>,
    /// The networks behind it; not empty means a site.
    pub site_lan: Vec<IpNet>,
    /// `Endpoint` of its block, as written.
    pub endpoint: Option<String>,
    /// Seconds between keepalives; 0 is none.
    pub keepalive: u16,
    /// The address and port its file still has, if they are no longer the server's.
    pub old_address: Option<OldAddress>,
    /// Whether it may connect, and with which key.
    pub admission: Admission,
}

/// The keys of a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKey {
    /// Its public key.
    pub public: PublicKey,
    /// The shared key of an adopted device.
    pub shared: Option<SecretKey>,
}

/// Whether a device may connect. A device that waits for its link has no key to connect with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// It may connect.
    Active(DeviceKey),
    /// An admin stopped it.
    Paused {
        /// Its key, kept for resume.
        key: DeviceKey,
        /// Unix time of the pause.
        since: u64,
    },
    /// Its end date passed.
    Ended {
        /// Its key, kept for a new date.
        key: DeviceKey,
        /// Unix time it ended.
        since: u64,
    },
    /// No key yet; none means the link was cancelled.
    Waiting(Option<Setup>),
}

/// What a device's own file sends into the tunnel. It is not a permission on the server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// All its traffic.
    #[default]
    Everything,
    /// Only the local networks.
    Lan,
    /// Only these ranges.
    Custom(Vec<IpNet>),
}

/// A device's resolver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeviceDns {
    /// The exit's, else the server's.
    #[default]
    Auto,
    /// A resolver on the server.
    Server,
    /// This one address.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    Address(Ipv4Addr),
}

/// The address a device's file still has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OldAddress {
    /// `host:port` as the file has it.
    pub address: String,
    /// Unix time of the change.
    pub since: u64,
}

/// The hosting company's `[Host]` block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HostFile {
    /// Its name.
    pub name: Option<String>,
    /// A picture for the footer.
    pub logo: Option<String>,
    /// Where to get help.
    pub support: Option<String>,
    /// Where its firewall is set.
    pub firewall_help: Option<String>,
    /// Its referral code.
    pub code: Option<String>,
    /// Exits and engines do not exist on this server.
    pub exits_and_engines_off: bool,
    /// Sets the daily look for a newer version.
    pub security_notice: Option<bool>,
}

/// A file that cannot be read as state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BrokenFile {
    /// The file.
    pub file: String,
    /// The first line that is wrong, from 1; 0 for the file as a whole.
    pub line: u32,
    /// What is wrong.
    pub code: Code,
}

/// A network's file as it lies on disk, when that is not what wgrest last accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundFile {
    /// SHA-256 of the text that was shown.
    pub hash: Hash,
    /// The text itself, from which adopting, applying and undoing are written; none if the
    /// file was deleted.
    pub text: Option<Secret>,
    /// What it says; none if the file was deleted or cannot be read.
    pub network: Option<Network>,
    /// The commands in it, which wgrest never runs.
    pub commands: Vec<String>,
}

#[cfg(test)]
mod tests;

//! Every error and fault code. No English text is made below the shell and the page.
#![deny(missing_docs)]

use std::collections::BTreeMap;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

macro_rules! codes {
    ($($(#[$doc:meta])+ $name:ident = $word:tt $status:expr,)+) => {
        /// The name of one thing that can be wrong, as the API sends it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
        pub enum Code {
            $($(#[$doc])+ #[serde(rename = $word)] $name,)+
        }

        impl Code {
            /// Every code there is, for the page's sentences and the tests.
            pub const ALL: &'static [Code] = &[$(Code::$name,)+];

            /// The word the API sends.
            pub fn as_str(self) -> &'static str {
                match self { $(Code::$name => $word,)+ }
            }

            /// The HTTP status of an answer that carries this code; none for a word that
            /// only explains a state and refuses nothing.
            pub fn status(self) -> Option<u16> {
                match self { $(Code::$name => $status,)+ }
            }
        }
    };
}

codes! {
    /// The request cannot be read or has a field that does not belong.
    BadRequest = "bad_request" Some(400),
    /// The request is larger than its route takes.
    TooLarge = "too_large" Some(413),
    /// There is no such object or route.
    NotFound = "not_found" Some(404),
    /// No session or token, or one that has ended.
    LoginNeeded = "login_needed" Some(401),
    /// Name or password is wrong.
    LoginWrong = "login_wrong" Some(401),
    /// The password was right and a two-step code is needed.
    CodeNeeded = "code_needed" Some(401),
    /// The two-step code is wrong, old or already used.
    CodeWrong = "code_wrong" Some(401),
    /// Too many tries; wait `retry_in` seconds.
    SlowDown = "slow_down" Some(429),
    /// The password was not typed in the last 15 minutes.
    PasswordAgain = "password_again" Some(403),
    /// This is only done over HTTPS, the VPN or loopback.
    NeedsHttps = "needs_https" Some(403),
    /// Somebody else changed the object since it was read.
    ChangedMeanwhile = "changed_meanwhile" Some(412),
    /// A PATCH or PUT without `If-Match`.
    EtagNeeded = "etag_needed" Some(428),
    /// Another change waits to be confirmed.
    ChangePending = "change_pending" Some(409),
    /// The engine this needs is not installed.
    EngineMissing = "engine_missing" Some(409),
    /// The call may spend a Free connection and did not say that it may.
    FreeConnectionCost = "free_connection_cost" Some(409),
    /// The ForestVPN account has no free seat.
    AccountFull = "account_full" Some(409),
    /// The only admin cannot be removed.
    LastAdmin = "last_admin" Some(409),
    /// A file or an interface already has this name, or is not ours.
    NameInUse = "name_in_use" Some(409),
    /// The change to confirm is no longer waiting.
    ConfirmGone = "confirm_gone" Some(410),
    /// The key is not a usable public key, or some device already has it.
    KeyInvalid = "key_invalid" Some(422),
    /// A device needs a network, and there is none yet.
    NoNetwork = "no_network" Some(409),
    /// The address that devices dial is not set yet.
    AddressNeeded = "address_needed" Some(422),
    /// A file is not valid at `line`.
    FileInvalid = "file_invalid" Some(422),
    /// The file of a server has no `ListenPort`.
    PortMissing = "port_missing" Some(422),
    /// A file says `SaveConfig = true`, so `wg-quick` would write over it.
    SaveConfig = "save_config" Some(422),
    /// The kernel or engine refused at `step` and the old state is back.
    NotApplied = "not_applied" Some(422),
    /// The keeper does not answer.
    KeeperAway = "keeper_away" Some(503),
    /// This part is not there yet, or the machine is not ready for it.
    NotReady = "not_ready" Some(503),
    /// A device or admin needs a name.
    NameEmpty = "name_empty" Some(422),
    /// The name is already used.
    NameTaken = "name_taken" Some(409),
    /// Another device already uses this address.
    AddressTaken = "address_taken" Some(409),
    /// No free address is left in the range.
    RangeFull = "range_full" Some(409),
    /// This is not an address.
    AddressInvalid = "address_invalid" Some(422),
    /// This is not a range.
    RangeInvalid = "range_invalid" Some(422),
    /// The range overlaps one that is in use.
    RangeClash = "range_clash" Some(409),
    /// The date is not in the future.
    DatePast = "date_past" Some(422),
    /// This is not a DNS address.
    DnsInvalid = "dns_invalid" Some(422),
    /// This is not a port.
    PortInvalid = "port_invalid" Some(422),
    /// Another program uses the port.
    PortTaken = "port_taken" Some(409),
    /// The file was changed outside wgrest and that is not yet decided.
    ChangedOnDisk = "changed_on_disk" Some(409),
    /// The setup link was used, cancelled or has ended.
    LinkGone = "link_gone" Some(410),
    /// "Only through the VPN" was asked from outside the VPN.
    VpnOnlyRefused = "vpn_only_refused" Some(409),
    /// The name does not point to this server.
    CertificateName = "certificate_name" Some(422),
    /// Let's Encrypt cannot reach the dashboard's port.
    CertificatePort = "certificate_port" Some(422),
    /// Let's Encrypt refuses more tries for now.
    CertificateLimit = "certificate_limit" Some(429),
    /// This is not a usable WireGuard file of a provider.
    ExitFileInvalid = "exit_file_invalid" Some(422),
    /// Commands in the provider's file were left out.
    ExitFileHooks = "exit_file_hooks" Some(422),
    /// ForestVPN Free is used up for now.
    FreeUsedUp = "free_used_up" Some(409),
    /// ForestVPN refused the connection.
    FreeRefused = "free_refused" Some(409),
    /// An account number is only taken over HTTPS.
    PairingHttps = "pairing_https" Some(403),
    /// The downloaded file is not the one that was signed.
    DownloadMismatch = "download_mismatch" Some(422),
    /// The download stopped.
    DownloadFailed = "download_failed" Some(503),
    /// This build does not download the engine.
    DownloadUnlicensed = "download_unlicensed" Some(403),
    /// There is no engine for this machine.
    EngineUnavailable = "engine_unavailable" Some(422),
    /// The hosting company turned exits and engines off.
    TurnedOffByHost = "turned_off_by_host" Some(403),
    /// The backup passphrase is wrong, or the file is damaged.
    BackupPassphrase = "backup_passphrase" Some(422),
    /// The backup file is not complete.
    BackupDamaged = "backup_damaged" Some(422),
    /// The backup is from a newer version.
    BackupNewer = "backup_newer" Some(422),
    /// The disk is full or cannot be written.
    DiskFull = "disk_full" Some(503),
    /// ForestVPN's router package owns this.
    PackageOwnsRouting = "package_owns_routing" Some(422),
    /// A password shorter than 12 characters.
    PasswordShort = "password_short" Some(422),
    /// The network's engine does not run or does not answer.
    EngineStopped = "engine_stopped" Some(503),
    /// The kernel has no WireGuard.
    ModuleMissing = "module_missing" Some(503),
    /// No packet has reached the network's port.
    NoPackets = "no_packets" Some(503),
    /// The server has no address that others can reach.
    NoPublicAddress = "no_public_address" Some(503),
    /// The server does not forward packets.
    ForwardingOff = "forwarding_off" Some(503),
    /// Another firewall drops the traffic.
    DroppedBy = "dropped_by" Some(503),
    /// The NAT rule is missing.
    NatMissing = "nat_missing" Some(503),
    /// Two networks, sites or the LAN use the same addresses.
    AddressClash = "address_clash" Some(409),
    /// The exit does not answer.
    ExitNoAnswer = "exit_no_answer" Some(503),
    /// The exit is still connecting.
    ExitConnecting = "exit_connecting" Some(503),
    /// The resolver does not answer.
    DnsNoAnswer = "dns_no_answer" Some(503),
    /// Large packets get lost.
    LargePacketsLost = "large_packets_lost" Some(503),
    /// The server itself has no internet.
    ServerOffline = "server_offline" Some(503),
    /// Another program keeps removing what wgrest puts there.
    KeptRemoving = "kept_removing" Some(503),
    /// A range of a file got no route because it would take the server's own way.
    RouteLeftOut = "route_left_out" Some(409),
    /// The clock cannot be trusted, so nothing is ended.
    ClockUnsure = "clock_unsure" Some(503),
    /// The certificate ends soon and could not be renewed.
    CertificateExpiring = "certificate_expiring" Some(503),
    /// Turning on needs a linked ForestVPN account.
    LinkNeeded = "link_needed" Some(409),
    /// The account has no room for another exit. Only a reason in `live.apps`.
    ExitLimit = "exit_limit" None,
    /// Somebody on the account refused this server. Only a reason in `live.apps`.
    RefusedInApp = "refused_in_app" None,
    /// This server cannot do what the apps need. Only a reason in `live.apps`.
    NotPossibleHere = "not_possible_here" None,
    /// Something else is running. Try again in a moment.
    Busy = "busy" Some(409),
    /// Another program has the port of the dashboard. Only a fault.
    PagePortTaken = "page_port_taken" None,
    /// The page is open at a name that the waiting change takes away.
    ConfirmElsewhere = "confirm_elsewhere" Some(409),
    /// The dashboard is set to listen on an IPv6 address and the kernel has no IPv6. Only a fault.
    PageNoIpv6 = "page_no_ipv6" None,
}

// By hand: the derived one is 30 KB on a router.
impl<'de> Deserialize<'de> for Code {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let word = String::deserialize(from)?;
        let code = Code::ALL.iter().find(|code| code.as_str() == word);
        code.copied()
            .ok_or_else(|| D::Error::custom(format_args!("unknown code `{word}`")))
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One value that a sentence shows, such as a person's name or seconds to wait.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(untagged)]
pub enum Value {
    /// A count, a line, a time.
    Number(u64),
    /// A name, a step, an address.
    Text(String),
}

/// The values of a sentence, by their names. In the steps of the check and in faults these are
/// all the names there are:
///
/// * `address`: the server's address behind a router, or the one devices leave from.
/// * `ago`: seconds since the last packet or handshake.
/// * `bytes`: the largest packet that passes.
/// * `command`: what installs the missing module.
/// * `devices`: how many devices use the exit.
/// * `errno`, `reason`: the system's own word for what it refused; no sentence shows them.
/// * `line`, `file`: where a file cannot be read.
/// * `ms`: how long an answer took.
/// * `name`: the exit, the program, the firewall or the holder of a range.
/// * `network`: the network's interface.
/// * `port`: a UDP port.
/// * `range`: the addresses that two have.
/// * `resolver`: who did not answer a question; no sentence shows it.
/// * `rules`: how many rules were added to another firewall.
/// * `since`, `until`: a time in seconds of 1970.
/// * `uplink`: the card the server's own way out goes by.
pub type Values = BTreeMap<String, Value>;

#[cfg(test)]
mod tests;

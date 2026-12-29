//! `GET /live` and what stands in it.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::{AppsLive, Problem, Standing, Step, Tier};
use crate::code::{Code, Values};
use crate::model::{
    BrokenFile, DeviceId, ExitId, ExitRef, Hash, IfName, Location, Revision, Secret,
};

/// `GET /live`: what moves. The page shows it as it is; only `live()` judges.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Live {
    /// The revision of the state it was made from.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub revision: Revision,
    /// Unix time it was made.
    pub at: u64,
    /// The faults that stand.
    pub faults: Vec<FaultDoc>,
    /// Each device's state.
    #[cfg_attr(feature = "openapi", schema(value_type = std::collections::HashMap<String, LiveDevice>))]
    pub devices: BTreeMap<DeviceId, LiveDevice>,
    /// Each exit's state.
    #[cfg_attr(feature = "openapi", schema(value_type = std::collections::HashMap<String, ExitState>))]
    pub exits: BTreeMap<ExitId, ExitState>,
    /// The switch for the ForestVPN apps; null while it is off.
    pub apps: Option<AppsLive>,
    /// The account and its plan; null while the engine is not read.
    pub forestvpn: Option<ForestVpnLive>,
    /// Unix time a packet last arrived, by network.
    #[cfg_attr(feature = "openapi", schema(value_type = std::collections::HashMap<String, u64>))]
    pub arrived: BTreeMap<IfName, u64>,
    /// A change that undoes itself unless kept.
    pub confirm: Option<Confirm>,
    /// Files changed outside wgrest.
    pub changed: Vec<ChangedFile>,
    /// Devices whose file has the old address.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub old_address: Vec<DeviceId>,
    /// The check that runs or ran last.
    pub check: Option<Check>,
    /// A download or installation in progress.
    pub job: Option<Job>,
    /// An open pairing.
    pub pair: Option<Pair>,
    /// The outcome of the last upgrade.
    pub upgrade: Option<Upgrade>,
}

/// What the page needs of the ForestVPN account, also when only the apps are on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ForestVpnLive {
    /// An account is linked.
    pub linked: bool,
    /// The plan.
    pub tier: Option<Tier>,
    /// The city in use.
    pub city: Option<String>,
    /// The place of the file was refused; the exit stays where it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_change: Option<RefusedChange>,
}

/// A change of the exit's place that ForestVPN refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RefusedChange {
    /// The place that was asked for.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub location: Location,
    /// ForestVPN's code, such as `cp.quota_exceeded`.
    pub code: String,
    /// Unix time it is asked for again; none where only the admin's choice asks.
    pub again: Option<u64>,
}

/// A fault as the page, the shell and `/metrics` show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FaultDoc {
    /// Where.
    pub step: Step,
    /// Which network, if one.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub network: Option<IfName>,
    /// What.
    pub code: Code,
    /// What the sentence shows.
    #[serde(default, skip_serializing_if = "Values::is_empty")]
    pub values: Values,
    /// Unix time it was first seen.
    pub since: u64,
    /// Unix time of the next try.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<u64>,
}

impl From<Standing> for FaultDoc {
    fn from(standing: Standing) -> Self {
        Self {
            step: standing.fault.step,
            network: standing.fault.network,
            code: standing.fault.code,
            values: standing.fault.values,
            since: standing.since,
            retry_at: standing.retry_at,
        }
    }
}

/// The word for a device. A reason exists only for "No internet".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeviceState {
    /// A handshake in the last 3 minutes and an open way out.
    Online,
    /// An older handshake.
    LastSeen,
    /// No handshake ever.
    NeverConnected,
    /// Stopped by an admin.
    Paused,
    /// Its end date passed.
    Ended,
    /// It cannot reach the internet.
    NoInternet {
        /// Why.
        reason: Code,
        /// What the sentence shows.
        #[serde(default, skip_serializing_if = "Values::is_empty")]
        values: Values,
    },
}

/// One device now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LiveDevice {
    /// Its word, and the reason if any.
    #[serde(flatten)]
    pub state: DeviceState,
    /// Unix time of the last handshake.
    pub handshake: Option<u64>,
    /// Its source address, only while it is connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub from: Option<IpAddr>,
    /// Bytes per second to it.
    pub down: u64,
    /// Bytes per second from it.
    pub up: u64,
    /// Bytes in 24 hours.
    pub day: u64,
    /// Its session is post-quantum: its file is the one for quantum clients, which has no
    /// connection while the network runs another engine than fvpnq.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quantum: bool,
}

/// The word for an exit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExitState {
    /// It answered.
    Open {
        /// Unix time of the last answer.
        since: u64,
    },
    /// Not yet, and no probe was missed.
    Connecting,
    /// It does not answer.
    NoAnswer {
        /// Unix time of the first miss.
        since: u64,
    },
    /// ForestVPN Free has nothing left.
    UsedUp {
        /// Unix time it returns.
        until: Option<u64>,
    },
    /// ForestVPN refused for another reason.
    Refused {
        /// Its code.
        code: String,
        /// Unix time of the next try.
        until: Option<u64>,
    },
    /// No device that is not paused uses it, or it is turned off.
    Off,
}

/// A change that waits for "Keep the change".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Confirm {
    /// Its number.
    pub id: u64,
    /// Unix time it undoes itself.
    pub until: u64,
}

/// What differs between two states, in the words of "1 device added".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum EditKind {
    /// A device is new.
    DeviceAdded,
    /// A device is gone.
    DeviceRemoved,
    /// A device differs.
    DeviceChanged,
    /// A network's own settings differ.
    NetworkChanged,
    /// An exit differs.
    ExitChanged,
    /// Server, admins or tokens differ.
    SettingsChanged,
}

/// One difference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Edit {
    /// Its kind.
    pub kind: EditKind,
    /// The name of the thing.
    pub name: Option<String>,
}

/// A state file that was changed outside.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ChangedFile {
    /// The network.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub file: IfName,
    /// Unix time it was noticed.
    pub at: u64,
    /// What differs from what runs.
    pub edits: Vec<Edit>,
    /// Set if the file cannot be read.
    pub broken: Option<BrokenFile>,
}

/// A file on the server that was found or changed, as `GET /files` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FoundDoc {
    /// The network.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub file: IfName,
    /// Whether wgrest looks after this network already.
    pub ours: bool,
    /// The names of its devices, as far as they have one.
    pub devices: Vec<String>,
    /// How many have none.
    pub unnamed: u32,
    /// Its commands, which wgrest never runs.
    pub commands: Vec<String>,
    /// What differs from what runs.
    pub edits: Vec<Edit>,
    /// Set if it cannot be read.
    pub broken: Option<BrokenFile>,
    /// SHA-256 of the text; none if the file was deleted.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub seen: Option<Hash>,
}

/// The names of the check's steps, in the order of the route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum CheckName {
    /// The device that was asked about.
    Device,
    /// The network's engine.
    Engine,
    /// Packets arrive.
    Port,
    /// Forwarding.
    Forwarding,
    /// Other firewalls.
    OtherFirewalls,
    /// NAT.
    Nat,
    /// Address clash.
    AddressClash,
    /// An exit and its routing.
    Exit,
    /// DNS.
    Dns,
    /// Large packets.
    LargePackets,
    /// The clock.
    Clock,
    /// The ForestVPN apps; amber at most, it never cuts.
    Apps,
}

/// How one step went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum CheckResult {
    /// It is being tested.
    Running,
    /// It works.
    Fine {
        /// What the sentence shows, such as the time an answer took.
        #[serde(default, skip_serializing_if = "Values::is_empty")]
        values: Values,
    },
    /// The way ends here.
    Broken {
        /// What is wrong.
        code: Code,
        /// What the sentence shows.
        #[serde(default, skip_serializing_if = "Values::is_empty")]
        values: Values,
    },
    /// It works, but look.
    Warn {
        /// What to look at.
        code: Code,
        /// What the sentence shows.
        #[serde(default, skip_serializing_if = "Values::is_empty")]
        values: Values,
    },
    /// No way to know: never shown as fine.
    NotTested,
    /// Behind a broken step.
    NotReached,
}

/// One step of the check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CheckStep {
    /// Which step.
    pub step: CheckName,
    /// For the exit, DNS and packet steps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub exit: Option<ExitRef>,
    /// How it went.
    #[serde(flatten)]
    pub result: CheckResult,
}

/// The check as a whole.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Check {
    /// Unix time it started.
    pub at: u64,
    /// Whether it still runs.
    pub running: bool,
    /// Nothing was sent to test: it is what was seen at `at`.
    pub passive: bool,
    /// Its steps.
    pub steps: Vec<CheckStep>,
}

/// What a long task does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// Fetching the engine.
    Download,
    /// Checking and installing it.
    Install,
}

/// How far a long task is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Job {
    /// What it does.
    pub kind: JobKind,
    /// Bytes done.
    pub done: u64,
    /// Bytes in all.
    pub total: u64,
    /// Set when it failed.
    pub failed: Option<Problem>,
}

/// An open pairing with ForestVPN.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Pair {
    /// The code to confirm.
    pub code: Secret,
    /// The address to open, printed in full.
    pub open: String,
    /// Unix time the code ends.
    pub until: u64,
}

/// The address ends in the code, so neither is printed.
impl std::fmt::Debug for Pair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pair")
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}

/// How the last upgrade went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Upgrade {
    /// The version before.
    pub from: String,
    /// The version tried.
    pub to: String,
    /// False if the old one is back.
    pub kept: bool,
    /// Unix time.
    pub at: u64,
}

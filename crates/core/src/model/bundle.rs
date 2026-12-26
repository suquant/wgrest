//! All state files in one.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{as_string, string_schema, ExitId, IfName, Secret};
use crate::code::Code;

/// A name of a file in a bundle; no other name can exist.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum BundleFile {
    /// `wireguard/<net>.conf`.
    WireGuard(IfName),
    /// `wgrest.conf`.
    Settings,
    /// `exits/<id>.conf`.
    Exit(ExitId),
    /// `uci/network`.
    UciNetwork,
    /// `uci/wgrest`.
    UciWgrest,
    /// `uci/firewall`.
    UciFirewall,
}

impl std::str::FromStr for BundleFile {
    type Err = Code;
    fn from_str(text: &str) -> Result<Self, Code> {
        let stem = |prefix: &str| text.strip_prefix(prefix)?.strip_suffix(".conf");
        Ok(match text {
            "wgrest.conf" => Self::Settings,
            "uci/network" => Self::UciNetwork,
            "uci/wgrest" => Self::UciWgrest,
            "uci/firewall" => Self::UciFirewall,
            _ => match (stem("wireguard/"), stem("exits/")) {
                (Some(net), _) => Self::WireGuard(net.parse()?),
                (_, Some(id)) => Self::Exit(id.parse()?),
                _ => return Err(Code::BadRequest),
            },
        })
    }
}

impl std::fmt::Display for BundleFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WireGuard(net) => write!(f, "wireguard/{net}.conf"),
            Self::Settings => f.write_str("wgrest.conf"),
            Self::Exit(id) => write!(f, "exits/{id}.conf"),
            Self::UciNetwork => f.write_str("uci/network"),
            Self::UciWgrest => f.write_str("uci/wgrest"),
            Self::UciFirewall => f.write_str("uci/firewall"),
        }
    }
}
as_string!(BundleFile);

/// All state files in one: `accepted.json`, `next.json` and, sealed, a backup.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bundle {
    /// The format; only [`Bundle::FORMAT`] is read.
    #[serde(deserialize_with = "known_format")]
    pub format: u32,
    /// The version that made it.
    pub wgrest: String,
    /// Unix time it was made.
    pub made: u64,
    /// Each file's whole text.
    pub files: BTreeMap<BundleFile, Secret>,
    /// Fields of a later version, kept as they are.
    #[serde(flatten)]
    pub rest: BTreeMap<String, serde_json::Value>,
}

impl Bundle {
    /// The one format there is.
    pub const FORMAT: u32 = 1;
}

fn known_format<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    match u32::deserialize(d)? {
        Bundle::FORMAT => Ok(Bundle::FORMAT),
        other => Err(serde::de::Error::custom(format!("unknown format {other}"))),
    }
}

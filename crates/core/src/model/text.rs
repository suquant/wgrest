//! Values that are checked when they are made, so that no later code has to check again.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::code::Code;
use crate::model::Certificate;
use crate::tunnel::IpNet;

/// Makes the types whose JSON is a string appear as one in the schema.
macro_rules! string_schema {
    ($($name:ty),+) => {$(
        #[cfg(feature = "openapi")]
        impl utoipa::PartialSchema for $name {
            fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
                <String as utoipa::PartialSchema>::schema()
            }
        }
        #[cfg(feature = "openapi")]
        impl utoipa::ToSchema for $name {}
    )+};
}
pub(crate) use string_schema;

/// String serde and display through `parse` and `Display`.
macro_rules! as_string {
    ($($name:ident),+) => {$(
        impl TryFrom<String> for $name {
            type Error = Code;
            fn try_from(text: String) -> Result<Self, Code> {
                text.parse()
            }
        }
        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.to_string()
            }
        }
        string_schema!($name);
    )+};
}
pub(crate) use as_string;

/// A string newtype with one rule; a value that breaks it cannot exist.
macro_rules! checked_text {
    ($(#[$doc:meta])+ $name:ident, $error:ident, $rule:expr) => {
        $(#[$doc])+
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// The text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl std::str::FromStr for $name {
            type Err = Code;
            fn from_str(text: &str) -> Result<Self, Code> {
                let rule: fn(&str) -> bool = $rule;
                if rule(text) {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(Code::$error)
                }
            }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
        as_string!($name);
    };
}

/// Control characters, line separators, and the marks that change the direction of what follows.
fn breaks_a_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

checked_text!(
    /// A name, title or note: one line of at most 200 bytes, so it cannot add a line to a file.
    /// It turns no text around it round, and it is no step in the address of a route.
    #[derive(Debug)]
    Name,
    NameEmpty,
    |t| !matches!(t.trim(), "" | "." | "..") && t.len() <= 200 && !t.chars().any(breaks_a_line)
);

checked_text!(
    /// An interface name that the kernel and a file name both take.
    #[derive(Debug)]
    IfName,
    BadRequest,
    |t| (1..=15).contains(&t.len())
        && t != "."
        && t != ".."
        && !t.starts_with('-')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_=+.-".contains(&b))
);

checked_text!(
    /// A device's id: 8 lower case letters or digits.
    #[derive(Debug)]
    DeviceId,
    BadRequest,
    |t| t.len() == 8
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
);

checked_text!(
    /// What devices dial or a certificate names: an IP address or a host name, without a port.
    #[derive(Debug)]
    HostName,
    AddressInvalid,
    |t| t.parse::<IpAddr>().is_ok()
        || (t.len() <= 253
            && t.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
);

impl Certificate {
    /// `NAME FROM`, as `Proxy =` in the files and `WGREST_PROXY` have it. FROM is an address
    /// or a range.
    pub fn proxy(words: &str) -> Result<Self, Code> {
        let mut words = words.split_whitespace();
        let (Some(name), Some(from), None) = (words.next(), words.next(), words.next()) else {
            return Err(Code::RangeInvalid);
        };
        let from = match from.parse::<IpAddr>() {
            Ok(one) => IpNet::new(one, if one.is_ipv4() { 32 } else { 128 })?,
            Err(_) => from.parse()?,
        };
        let proxy = Self::Proxy {
            name: name.parse()?,
            from,
        };
        proxy.check()?;
        Ok(proxy)
    }

    /// The name that the page is opened at, where the certificate has one.
    pub fn name(&self) -> Option<&HostName> {
        match self {
            Self::Own => None,
            Self::LetsEncrypt(name) | Self::Off(name) | Self::Proxy { name, .. } => Some(name),
        }
    }

    /// A proxy's range that takes in much of the internet would let anybody claim any address.
    pub fn check(&self) -> Result<(), Code> {
        match self {
            Self::Proxy { from, .. }
                if from.prefix() < if from.addr().is_ipv4() { 8 } else { 32 } =>
            {
                Err(Code::RangeInvalid)
            }
            _ => Ok(()),
        }
    }
}

checked_text!(
    /// A ForestVPN place: `smart` or the id of one.
    #[derive(Debug)]
    Location,
    BadRequest,
    |t| (1..=32).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
);

checked_text!(
    /// The shared value of two-step codes, in base32 as the code to scan carries it.
    TwoStep,
    CodeWrong,
    |t| (16..=64).contains(&t.len()) && t.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
);

impl std::fmt::Debug for TwoStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

/// Text that must not be printed: a password, a session, a link's code, a file with keys in it.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Takes the text.
    pub fn new(text: String) -> Self {
        Self(text)
    }

    /// The text, for the places that must use it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex<const N: usize>(text: &str) -> Result<[u8; N], Code> {
    let mut out = [0u8; N];
    let digits = text.as_bytes();
    if digits.len() != N * 2 {
        return Err(Code::BadRequest);
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(Code::BadRequest),
    };
    for (slot, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        let [high, low] = *pair;
        *slot = digit(high)? << 4 | digit(low)?;
    }
    Ok(out)
}

macro_rules! hex_type {
    ($(#[$doc:meta])+ $name:ident, $len:literal) => {
        $(#[$doc])+
        #[derive(
            Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(pub [u8; $len]);

        impl std::str::FromStr for $name {
            type Err = Code;
            fn from_str(text: &str) -> Result<Self, Code> {
                unhex(text).map(Self)
            }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&hex(&self.0))
            }
        }
        as_string!($name);
    };
}

hex_type!(
    /// SHA-256 of a text, a link's code or a token.
    Hash,
    32
);

/// SHA-256 of a setup link's code, which is all the disk holds of it.
pub type LinkHash = Hash;
hex_type!(
    /// The first 8 bytes of SHA-256 over a state or an object: equal contents, equal value.
    Revision,
    8
);

/// What a write is based on: the object's tag as it was read, or `*` from a script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Etag {
    /// Whatever is there now.
    Any,
    /// Only if the object still has this tag.
    Is(Revision),
}

impl std::str::FromStr for Etag {
    type Err = Code;
    fn from_str(text: &str) -> Result<Self, Code> {
        if text == "*" {
            Ok(Self::Any)
        } else {
            text.parse().map(Self::Is)
        }
    }
}

impl std::fmt::Display for Etag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Is(revision) => revision.fmt(f),
        }
    }
}
as_string!(Etag);

/// The number of a provider's exit, which is also its routing table: 7101 to 7999.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExitNumber(u16);

impl ExitNumber {
    /// Refuses a number outside 7101 to 7999.
    pub fn new(number: u16) -> Result<Self, Code> {
        if (7101..=7999).contains(&number) {
            Ok(Self(number))
        } else {
            Err(Code::BadRequest)
        }
    }

    /// The number.
    pub fn get(self) -> u16 {
        self.0
    }
}

/// An exit that is not Direct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum ExitId {
    /// The one ForestVPN exit.
    ForestVpn,
    /// A provider's file.
    File(ExitNumber),
}

impl std::str::FromStr for ExitId {
    type Err = Code;
    fn from_str(text: &str) -> Result<Self, Code> {
        if text == "forestvpn" {
            return Ok(Self::ForestVpn);
        }
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Code::BadRequest);
        }
        let number = text.parse().map_err(|_| Code::BadRequest)?;
        ExitNumber::new(number).map(Self::File)
    }
}

impl std::fmt::Display for ExitId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForestVpn => f.write_str("forestvpn"),
            Self::File(number) => write!(f, "{}", number.get()),
        }
    }
}
as_string!(ExitId);

/// Where a device's internet traffic leaves.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub enum ExitRef {
    /// From the server's own address.
    #[default]
    Direct,
    /// Through an exit.
    Via(ExitId),
}

impl std::str::FromStr for ExitRef {
    type Err = Code;
    fn from_str(text: &str) -> Result<Self, Code> {
        if text == "direct" {
            Ok(Self::Direct)
        } else {
            text.parse().map(Self::Via)
        }
    }
}

impl std::fmt::Display for ExitRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct => f.write_str("direct"),
            Self::Via(id) => id.fmt(f),
        }
    }
}
as_string!(ExitRef);

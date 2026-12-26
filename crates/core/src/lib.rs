//! Everything that can be decided without touching a machine: no I/O, no clock, no unsafe.

pub mod bundle;
pub mod change;
pub mod check;
pub mod code;
pub mod conf;
pub mod diff;
pub mod live;
pub mod model;
pub mod netplan;
#[cfg(all(test, feature = "openapi"))]
mod openapi;
pub mod provider;
pub mod tunnel;
pub mod uci;
pub mod wire;

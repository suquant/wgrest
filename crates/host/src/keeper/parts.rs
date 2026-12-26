//! The parts for the machine we run on.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wgrest_core::code::Code;
use wgrest_core::conf;
use wgrest_core::model::{DeviceId, HostFile, IfName, Refusal, StartedBy, State};
use wgrest_core::tunnel::{NetPlan, Now};
use wgrest_core::wire::{EngineDoc, ExitTarget, Facts, Fault, FixStep, ForestVpnCtx, Probe, Step};

use super::{Keeper, KeeperParts, Machine, Slow, Walk};
use crate::kernel::Kernel;
use crate::net::{self, Wake};
use crate::seams::{Store, Supervisor};
use crate::store_files::FileStore;
use crate::store_uci::UciStore;
use crate::supervise::{self, Child, Systemd};
use crate::supervise_procd::Procd;
use crate::text::TextSocket;
use crate::{check, forestvpn, install, netlink, probe, sys};

/// What decides where the state lives and who runs the engine units.
#[derive(Debug, PartialEq, Eq)]
enum Host {
    /// UCI and procd.
    OpenWrt,
    /// Files and systemd.
    Systemd,
    /// Files and the keeper's own children, as in a container.
    Other,
}

impl Host {
    fn of(root: &Path) -> Self {
        if root.join("etc/openwrt_release").exists() {
            Self::OpenWrt
        } else if root.join("run/systemd/system").is_dir() {
            Self::Systemd
        } else {
            Self::Other
        }
    }
}

/// The Linux we run on.
struct Linux;

fn openwrt() -> bool {
    Path::new("/etc/openwrt_release").exists()
}

impl Machine for Linux {
    fn now(&self) -> Now {
        Now {
            wall: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            boot: sys::boot_time().unwrap_or_default(),
        }
    }

    fn clock_synchronised(&self) -> bool {
        sys::clock_synchronised()
    }

    fn boot_id(&self) -> Option<String> {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()
    }

    fn facts(&self) -> Result<Facts, Fault> {
        net::facts()
    }

    fn apply(&self, plan: &NetPlan, step: Step) -> Result<(), Fault> {
        net::apply(plan, step)
    }

    fn link_del(&self, name: &IfName) -> Result<(), Fault> {
        netlink::link_del(name)
    }

    fn started_by(&self, name: &IfName) -> StartedBy {
        let wanted = format!("/etc/systemd/system/multi-user.target.wants/wg-quick@{name}.service");
        if Path::new(&wanted).symlink_metadata().is_ok() {
            StartedBy::WgQuick
        } else {
            StartedBy::Nothing
        }
    }

    fn wg_quick_off(&self, name: &IfName) -> Result<(), Fault> {
        match self.started_by(name) {
            StartedBy::WgQuick => supervise::wg_quick(name, false),
            StartedBy::Nothing => Ok(()),
        }
    }

    fn arrived(&self) -> BTreeMap<IfName, u64> {
        // No table yet is no packet yet.
        net::arrived().unwrap_or_default()
    }

    fn wake(&self) -> Option<Receiver<Wake>> {
        net::wake()
            .map_err(|fault| eprintln!("events {}", fault.code))
            .ok()
    }

    // The account is what the engine says, which the keeper remembers. Until it has said
    // anything there is none, and the plan is Free: nothing is spent by a guess.
    fn forestvpn(&self) -> ForestVpnCtx {
        let host_off = self.host().exits_and_engines_off;
        ForestVpnCtx {
            apps_possible: Keeper::apps_possible(std::env::consts::ARCH, openwrt(), host_off),
            openwrt: openwrt() && Path::new("/etc/init.d/forestvpn").exists(),
            engine: !install::program().as_os_str().is_empty(),
            linked: false,
            free: true,
        }
    }

    fn resolve(&self, endpoint: String) -> Slow<Option<SocketAddr>> {
        Box::new(move || {
            let mut found = endpoint.to_socket_addrs().into_iter().flatten();
            // IPv4 first: a server without IPv6 has no way to the other.
            let first = found.next();
            first.map(|a| {
                found
                    .find(|b| b.is_ipv4())
                    .filter(|_| a.is_ipv6())
                    .unwrap_or(a)
            })
        })
    }

    fn call(&self, devices: &[IpAddr]) {
        // To the discard port: the engine carries it from the port it listens on now, to where
        // it last heard the device. One it never heard gets nothing.
        for &device in devices {
            let any: IpAddr = match device {
                IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
            };
            if let Ok(socket) = UdpSocket::bind((any, 0)) {
                let _ = socket.send_to(&[0], (device, 9));
            }
        }
    }

    fn probe(&self, target: ExitTarget, now: Now) -> Slow<Probe> {
        Box::new(move || probe::exit(&target, now))
    }

    fn check(&self, state: State, device: Option<DeviceId>) -> Walk {
        Box::new(move |progress| check::run(&state, device.as_ref(), progress))
    }

    fn fix(&self, step: FixStep) -> Result<(), Fault> {
        check::fix(step)
    }

    fn engine_facts(&self) -> Result<EngineDoc, Refusal> {
        install::facts()
    }

    fn engine_install(&self, lowest_seq: u64) -> Slow<Result<u64, Refusal>> {
        let incoming = Path::new(super::WEB_ROOT).join("incoming");
        Box::new(move || install::from_incoming(&incoming, lowest_seq))
    }

    fn engine_back(&self) -> Result<(), Refusal> {
        install::go_back()
    }

    fn engine_remove(&self) -> Result<(), Refusal> {
        install::remove()?;
        let identity = Path::new(forestvpn::STATE);
        forestvpn::forget_identity(identity).map_err(|_| Code::DiskFull.into())
    }

    fn host(&self) -> HostFile {
        let off = HostFile {
            exits_and_engines_off: true,
            ..HostFile::default()
        };
        // A file that cannot be read means exits and engines are off.
        match std::fs::read_to_string("/etc/wgrest/host.conf") {
            Ok(text) => conf::host(&text).unwrap_or(off),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HostFile::default(),
            Err(_) => off,
        }
    }

    fn host_name(&self) -> String {
        let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        name.trim().to_owned()
    }
}

impl KeeperParts {
    /// What `keep` and `up` run with here.
    pub fn here() -> Self {
        let (store, supervisor): (Box<dyn Store>, Box<dyn Supervisor>) =
            match Host::of(Path::new("/")) {
                Host::OpenWrt => (Box::new(UciStore::default()), Box::new(Procd::default())),
                Host::Systemd => (Box::new(FileStore::default()), Box::new(Systemd::default())),
                Host::Other => (Box::new(FileStore::default()), Box::new(Child::default())),
            };
        Self {
            store,
            supervisor,
            kernel: Arc::new(Kernel::new()),
            text: Arc::new(TextSocket::new(Path::new("/var/run/forestvpn"))),
            forestvpn: Arc::new(forestvpn::Client::here()),
            machine: Box::new(Linux),
            run: PathBuf::from("/run/wgrest"),
            log: PathBuf::from("/var/lib/wgrest/log.jsonl"),
            socket: Some(PathBuf::from("/run/wgrest/keeper.sock")),
            confirm: Duration::from_secs(60),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_machine_decides_the_store_and_the_supervisor() {
        let root = std::env::temp_dir().join(format!("wgrest-host-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        assert_eq!(Host::of(&root), Host::Other);
        std::fs::create_dir_all(root.join("run/systemd/system")).unwrap();
        assert_eq!(Host::of(&root), Host::Systemd);
        std::fs::write(root.join("etc/openwrt_release"), "").unwrap();
        assert_eq!(Host::of(&root), Host::OpenWrt);
        std::fs::remove_dir_all(root).unwrap();
    }
}

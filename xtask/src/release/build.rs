//! The binaries of every target, built so that a second build gives the same bytes.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use super::{filled, manifest, missing, read, sbom, write, INSTALL};

pub struct Target {
    /// The file in `dist`.
    name: &'static str,
    pub triple: &'static str,
    /// What `zig cc -target` calls it.
    zig: &'static str,
}

const fn target(name: &'static str, triple: &'static str, zig: &'static str) -> Target {
    Target { name, triple, zig }
}

/// For a machine that wgrest installs on: with HTTPS.
pub const LINUX: [Target; 6] = [
    target(
        "wgrest-linux-x86_64",
        "x86_64-unknown-linux-musl",
        "x86_64-linux-musl",
    ),
    target(
        "wgrest-linux-i686",
        "i686-unknown-linux-musl",
        "x86-linux-musl",
    ),
    target(
        "wgrest-linux-aarch64",
        "aarch64-unknown-linux-musl",
        "aarch64-linux-musl",
    ),
    target(
        "wgrest-linux-armv7",
        "armv7-unknown-linux-musleabihf",
        "arm-linux-musleabihf",
    ),
    target(
        "wgrest-linux-armv6",
        "arm-unknown-linux-musleabi",
        "arm-linux-musleabi -mcpu=arm1176jzf_s",
    ),
    target(
        "wgrest-linux-riscv64",
        "riscv64gc-unknown-linux-musl",
        "riscv64-linux-musl",
    ),
];

/// For the OpenWrt feed, without HTTPS: these are what the feed is made of.
pub const OPENWRT: [Target; 6] = [
    target(
        "wgrest-openwrt-x86_64",
        "x86_64-unknown-linux-musl",
        "x86_64-linux-musl",
    ),
    target(
        "wgrest-openwrt-aarch64",
        "aarch64-unknown-linux-musl",
        "aarch64-linux-musl",
    ),
    target(
        "wgrest-openwrt-armv7",
        "armv7-unknown-linux-musleabihf",
        "arm-linux-musleabihf",
    ),
    target(
        "wgrest-openwrt-armv6",
        "arm-unknown-linux-musleabi",
        "arm-linux-musleabi -mcpu=arm1176jzf_s",
    ),
    target(
        "wgrest-openwrt-mips",
        "mips-unknown-linux-musl",
        "mips-linux-musleabi",
    ),
    target(
        "wgrest-openwrt-mipsel",
        "mipsel-unknown-linux-musl",
        "mipsel-linux-musleabi",
    ),
];

struct Tree {
    root: PathBuf,
    target: PathBuf,
    cargo_home: PathBuf,
    nightly: String,
}

pub fn run(command: &mut Command) -> Result<Vec<u8>, String> {
    let out = command
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("{command:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!("failed: {command:?}"));
    }
    Ok(out.stdout)
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set: run packaging/release/build.sh"))
}

fn script(path: &Path, body: &str) -> Result<(), String> {
    write(path, format!("#!/bin/sh\n{body}\n").as_bytes())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}

impl Tree {
    /// Builds one target and returns where its binary lies.
    fn build(&self, t: &Target, openwrt: bool) -> Result<PathBuf, String> {
        let mips = t.triple.starts_with("mips");
        let under = t.triple.replace('-', "_");
        let zig = self.target.join("zig");
        fs::create_dir_all(&zig).map_err(|e| e.to_string())?;
        let cc = zig.join(format!("cc-{}", t.triple));
        // The `cc` crate and rustc add flags that zig does not take.
        script(
            &cc,
            &format!(
                "n=$#; i=0\nwhile [ $i -lt $n ]; do a=$1; shift; i=$((i+1))\n\
                 case $a in --target=*|-Wl,-melf_i386) ;; *) set -- \"$@\" \"$a\" ;; esac; done\n\
                 exec zig cc -target {} \"$@\"",
                t.zig
            ),
        )?;
        let ar = zig.join("ar");
        script(&ar, "exec zig ar \"$@\"")?;

        let mut sysroot = Command::new("rustc");
        if mips {
            sysroot.arg(format!("+{}", self.nightly));
        }
        let sysroot = run(sysroot.args(["--print", "sysroot"]))?;
        let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot).trim());

        // No folder of the builder may end up in a binary.
        let maps = [
            (&sysroot.join("lib/rustlib/src/rust"), "/rust"),
            (&self.target, "/target"),
            (&self.cargo_home, "/cargo"),
            (&self.root, "/wgrest"),
        ];
        // rustc takes the last map that fits, so the folders inside the tree go last.
        let mut flags: Vec<String> = maps
            .iter()
            .rev()
            .map(|(from, to)| format!("--remap-path-prefix={}={to}", from.display()))
            .collect();
        let cflags: Vec<String> = maps
            .iter()
            .rev()
            .map(|(from, to)| format!("-ffile-prefix-map={}={to}", from.display()))
            .collect();

        let mut cargo = Command::new("cargo");
        cargo.current_dir(&self.root);
        // The standard library is built with the program: without backtraces, which a stripped
        // binary cannot name, and without the unwind tables that only they read. MIPS has no
        // other way to have one; elsewhere the pinned compiler is allowed to do it.
        if mips {
            cargo.arg(format!("+{}", self.nightly));
        } else {
            cargo.env("RUSTC_BOOTSTRAP", "1");
        }
        cargo.args(["build", "--locked", "--release", "-p", "wgrest"]);
        cargo.args(["--target", t.triple]);
        if openwrt {
            cargo.arg("--no-default-features");
        }
        let linker = if t.triple.starts_with("aarch64") {
            // zig refuses the fix for the Cortex-A53 erratum 843419; the toolchain's lld does it.
            flags.push("-Clink-arg=--fix-cortex-a53-843419".to_owned());
            PathBuf::from("rust-lld")
        } else {
            flags.push("-Clink-self-contained=no".to_owned());
            cc.clone()
        };
        cargo.args(["-Zbuild-std=std,panic_abort"]);
        cargo.args(["-Zbuild-std-features=optimize_for_size"]);
        flags.push("-Cforce-unwind-tables=no".to_owned());
        if mips {
            // ring has no assembly for it. At level z a login takes 1.6 times as long as at s,
            // and at 2 it takes 0.7 times, for the same size.
            cargo.args(["--config", "profile.release.package.ring.opt-level=2"]);
            flags.extend(["-Zlocation-detail=none", "-Zfmt-debug=shallow"].map(str::to_owned));
        }
        let output = self.target.join(if openwrt { "openwrt" } else { "linux" });
        cargo
            .env("CARGO_TARGET_DIR", &output)
            .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}"))
            .env(format!("CC_{under}"), &cc)
            .env(format!("AR_{under}"), &ar)
            .env(format!("CFLAGS_{under}"), cflags.join(" "))
            .env(
                format!("CARGO_TARGET_{}_LINKER", under.to_uppercase()),
                linker,
            )
            .env("ZIG_GLOBAL_CACHE_DIR", self.target.join("zig-cache"));
        eprintln!("== {}", t.name);
        run(&mut cargo)?;
        let binary = output.join(t.triple).join("release/wgrest");
        if mips {
            // A section that only a MIPS debugger reads; GNU objcopy does not know this CPU.
            let objcopy = sysroot.join("lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-objcopy");
            run(Command::new(objcopy).args(["-R", ".pdr"]).arg(&binary))?;
        }
        Ok(binary)
    }

    /// The page, from nothing: the binary holds it.
    fn page(&self) -> Result<(), String> {
        let ui = self.root.join("ui");
        for name in ["out", ".next"] {
            let _ = fs::remove_dir_all(ui.join(name));
        }
        for args in [
            &["ci", "--no-audit", "--no-fund"][..],
            &["run", "types"],
            &["run", "build"],
        ] {
            run(Command::new("npm")
                .current_dir(&ui)
                .args(args)
                .env("NEXT_TELEMETRY_DISABLED", "1"))?;
        }
        Ok(())
    }
}

/// Prints the size of every binary and refuses one that is over `budget.json`; with `partial` it
/// only names it, so that the rest of the check still runs.
fn sizes(root: &Path, built: &[(&str, u64)], partial: bool) -> Result<(), String> {
    let budget = read(&root.join("budget.json"))?;
    let budget: Value = serde_json::from_slice(&budget).map_err(|e| format!("budget.json: {e}"))?;
    let mut over = Vec::new();
    for (name, size) in built {
        let (kind, arch) = name
            .trim_start_matches("wgrest-")
            .split_once('-')
            .unwrap_or_default();
        // The budget is for the binary of a machine, and on MIPS for the router's.
        let most = budget
            .pointer(&format!("/binary_bytes/{arch}"))
            .and_then(Value::as_u64)
            .filter(|_| kind == "linux" || arch.starts_with("mips"));
        match most {
            Some(most) => println!("size {name} {size} of {most}"),
            None => println!("size {name} {size}"),
        }
        if most.is_some_and(|most| *size > most) {
            over.push(*name);
        }
    }
    let said = format!("over budget.json: {}", over.join(", "));
    match (over.is_empty(), partial) {
        (true, _) => Ok(()),
        (false, true) => {
            println!("{said}");
            Ok(())
        }
        (false, false) => Err(said),
    }
}

/// Everything that is built from source into `dist`, which has to be empty. With `partial` the
/// parts that other folders of `packaging` give may be absent.
pub fn all(root: &Path, dist: &Path, partial: bool) -> Result<(), String> {
    let absent = missing(root);
    if !absent.is_empty() {
        let absent = absent.join("\n  ");
        if !partial {
            return Err(format!("no release can be made, missing:\n  {absent}"));
        }
        println!("missing from the tree:\n  {absent}");
    }
    let tree = Tree {
        root: root.to_owned(),
        target: PathBuf::from(env("CARGO_TARGET_DIR")?),
        cargo_home: PathBuf::from(env("CARGO_HOME")?),
        nightly: env("WGREST_NIGHTLY")?,
    };
    if fs::read_dir(dist).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{}: not empty", dist.display()));
    }
    // The bare binaries, for the image and the feed; a release publishes archives.
    let bin = dist.join("bin");
    fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
    tree.page()?;
    let mut built = Vec::new();
    for (targets, is_openwrt) in [(&LINUX, false), (&OPENWRT, true)] {
        for t in targets {
            let binary = tree.build(t, is_openwrt)?;
            let size = fs::copy(&binary, bin.join(t.name)).map_err(|e| e.to_string())?;
            built.push((t.name, size));
            if !is_openwrt {
                archive(root, &tree.target, dist, t.name, &binary)?;
            }
        }
    }
    let says = Command::new(bin.join(format!("wgrest-linux-{}", manifest::arch())))
        .arg("--version")
        .output()
        .map_err(|e| format!("the built binary does not start: {e}"))?;
    let expected = format!("wgrest {}", env!("CARGO_PKG_VERSION"));
    if String::from_utf8_lossy(&says.stdout).trim() != expected {
        let missing = format!("`wgrest --version` does not answer `{expected}`");
        if !partial {
            return Err(missing);
        }
        println!("missing from the tree:\n  {missing}");
    }
    let parts = sbom::make(root)?;
    write(&dist.join("wgrest-sbom.cdx.json"), parts.as_bytes())?;
    if root.join(INSTALL).is_file() {
        write(&dist.join("install.sh"), filled(root)?.as_bytes())?;
    }
    sizes(root, &built, partial)
}

/// The archive that `install.sh` unpacks: the program and its units, with no time, owner or order
/// of the machine that packed it.
fn archive(root: &Path, work: &Path, dist: &Path, name: &str, binary: &Path) -> Result<(), String> {
    let arch = name.trim_start_matches("wgrest-linux-");
    let top = format!("wgrest-{}-linux-{arch}", env!("CARGO_PKG_VERSION"));
    let staging = work.join("archive");
    let _ = fs::remove_dir_all(&staging);
    let units = staging.join(&top).join("systemd");
    fs::create_dir_all(&units).map_err(|e| e.to_string())?;
    fs::copy(binary, staging.join(&top).join("wgrest")).map_err(|e| e.to_string())?;
    let ours = root.join("packaging/systemd");
    for unit in fs::read_dir(ours).map_err(|e| e.to_string())? {
        let unit = unit.map_err(|e| e.to_string())?;
        fs::copy(unit.path(), units.join(unit.file_name())).map_err(|e| e.to_string())?;
    }
    let tar = staging.join("archive.tar");
    run(Command::new("tar")
        .args([
            "--sort=name",
            "--mtime=@0",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
        ])
        .args(["--format=gnu", "--mode=u=rwX,go=rX", "-cf"])
        .arg(&tar)
        .arg("-C")
        .arg(&staging)
        .arg(&top))?;
    let packed = run(Command::new("gzip").args(["-9", "-n", "-c"]).arg(&tar))?;
    write(&dist.join(format!("{top}.tar.gz")), &packed)
}

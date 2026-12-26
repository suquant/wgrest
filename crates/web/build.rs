//! Puts the built page, or a placeholder, into `$OUT_DIR/assets.rs`.

#[path = "../../xtask/src/embed.rs"]
mod embed;

use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = std::env::var_os("OUT_DIR").ok_or("no OUT_DIR")?;
    // While `ui/out` is missing this runs on every build, which costs a rebuild of this crate.
    println!("cargo::rerun-if-changed=../../ui/out");
    println!("cargo::rerun-if-changed=../../xtask/src/embed.rs");
    embed::write(Path::new("../../ui/out"), Path::new(&out))?;
    Ok(())
}

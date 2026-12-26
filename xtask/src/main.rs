//! Build helpers: `cargo xtask <task>`.

mod budget;
mod embed;
mod length;
mod release;

use std::path::Path;
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let said = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["release", rest @ ..] => return release::run(rest),
        ["length"] => length::check(&root),
        ["budget"] => budget::check(&root),
        ["embed", out] => {
            embed::write(&root.join("ui/out"), Path::new(out)).map_err(|e| e.to_string())
        }
        ["openapi"] => openapi(&root, false),
        ["openapi", "--update"] => openapi(&root, true),
        _ => {
            Err("tasks: budget, embed <dir>, length, openapi [--update], release [...]".to_owned())
        }
    };
    match said {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// The difference between `api/openapi.json` and the types; with `update`, writes the file.
fn openapi(root: &Path, update: bool) -> Result<(), String> {
    let mut cargo = Command::new(env!("CARGO"));
    cargo.current_dir(root).args([
        "test",
        "--locked",
        "-q",
        "-p",
        "wgrest-core",
        "--features",
        "openapi",
        "openapi",
    ]);
    if update {
        cargo.env("WGREST_UPDATE", "1");
    }
    let status = cargo.status().map_err(|e| format!("cargo: {e}"))?;
    status.success().then_some(()).ok_or_else(|| {
        "api/openapi.json is not what the types say: cargo xtask openapi --update".to_owned()
    })
}

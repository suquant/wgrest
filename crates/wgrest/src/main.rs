//! `wgrest`: picks `up`, `keep`, `web` or a verb.

mod cli;

fn main() -> std::process::ExitCode {
    cli::run()
}

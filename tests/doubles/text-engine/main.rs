//! `text-engine <socket>`: the stand-in of `serve.rs` behind a socket of its own.

mod serve;

use std::os::unix::net::UnixListener;
use std::process::ExitCode;

fn main() -> ExitCode {
    let listener = std::env::args_os()
        .nth(1)
        .and_then(|path| UnixListener::bind(path).ok());
    let Some(listener) = listener else {
        eprintln!("usage: text-engine <a socket that is not there yet>");
        return ExitCode::FAILURE;
    };
    serve::serve(listener, |_| {});
    ExitCode::SUCCESS
}

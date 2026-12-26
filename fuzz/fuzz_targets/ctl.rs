//! The readers of the engine's replies.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wgrest_host::forestvpn::read_replies(data);
});

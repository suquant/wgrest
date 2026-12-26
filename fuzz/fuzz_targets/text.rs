//! The text reader.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wgrest_host::text::fuzz(data);
});

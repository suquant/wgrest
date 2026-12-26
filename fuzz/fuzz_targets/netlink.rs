//! The netlink readers.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    wgrest_host::netlink::fuzz(data);
});

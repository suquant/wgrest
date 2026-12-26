//! One message line, as web sends it and as the keeper answers.
#![no_main]

use wgrest_core::wire::{Message, Reply};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<Message>(data);
    let _ = serde_json::from_slice::<Reply>(data);
});

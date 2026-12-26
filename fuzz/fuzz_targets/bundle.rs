//! The backup and bundle reader. Without a passphrase: deriving a key is what takes long.
#![no_main]

use wgrest_core::model::{Bundle, Secret};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<Bundle>(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Bundle::open(&Secret::new(text.to_owned()), None);
    }
});

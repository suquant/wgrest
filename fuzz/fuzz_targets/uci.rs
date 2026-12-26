//! The UCI text reader.
#![no_main]

use wgrest_core::model::{Bundle, BundleFile, Secret};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(conf) = wgrest_core::uci::parse(text) {
        assert_eq!(conf.to_string(), text);
    }
    let bundle = Bundle {
        format: Bundle::FORMAT,
        wgrest: String::new(),
        made: 0,
        files: [BundleFile::UciNetwork, BundleFile::UciWgrest]
            .into_iter()
            .map(|f| (f, Secret::new(text.to_owned())))
            .collect(),
        rest: Default::default(),
    };
    let _ = wgrest_core::uci::state(&bundle);
});

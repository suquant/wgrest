//! The state file reader and editor.
#![no_main]

use wgrest_core::model::{Bundle, BundleFile, Secret};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(conf) = wgrest_core::conf::parse(text) {
        assert_eq!(conf.to_string(), text);
    }
    let _ = wgrest_core::conf::host(text);
    let _ = wgrest_core::conf::commands(text);
    let Ok(name) = "wg0".parse() else { return };
    let _ = wgrest_core::conf::network(&name, text);
    let files = [
        BundleFile::WireGuard(name),
        BundleFile::Settings,
        BundleFile::Exit(wgrest_core::model::ExitId::ForestVpn),
    ];
    let bundle = Bundle {
        format: Bundle::FORMAT,
        wgrest: String::new(),
        made: 0,
        files: files
            .into_iter()
            .map(|f| (f, Secret::new(text.to_owned())))
            .collect(),
        rest: Default::default(),
    };
    let _ = wgrest_core::conf::state(&bundle);
});

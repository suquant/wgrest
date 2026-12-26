//! The page's byte budget (`budget.json`), and no inline script or style in its HTML.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use crate::embed::{files, gzip};

pub fn check(root: &Path) -> Result<(), String> {
    let budget = std::fs::read_to_string(root.join("budget.json")).map_err(|e| e.to_string())?;
    let budget: Value = serde_json::from_str(&budget).map_err(|e| format!("budget.json: {e}"))?;
    let out = root.join("ui/out");
    let size = |name: &str| -> Result<usize, String> {
        let bytes = std::fs::read(out.join(name)).map_err(|e| format!("ui/out/{name}: {e}"))?;
        gzip(&bytes).map(|g| g.len()).map_err(|e| e.to_string())
    };
    let mut all = Vec::new();
    for path in files(&out).map_err(|e| e.to_string())? {
        let name = path.strip_prefix(&out).map_err(|e| e.to_string())?;
        all.push(name.to_string_lossy().into_owned());
    }
    let (mut wrong, mut first, mut named) = (Vec::new(), BTreeSet::new(), BTreeSet::new());
    for name in all.iter().filter(|n| n.ends_with(".html")) {
        let html = std::fs::read_to_string(out.join(name)).map_err(|e| e.to_string())?;
        for tag in tags(&html) {
            if let Some(why) = inline(tag) {
                wrong.push(format!("ui/out/{name}: {why}: <{tag}>"));
            }
            let link = attribute(tag, "src").or_else(|| attribute(tag, "href"));
            let Some(file) = link.and_then(|l| l.strip_prefix('/')) else {
                continue;
            };
            named.insert(file.to_owned());
            // A browser of our list never fetches the `nomodule` polyfills.
            if name == "index.html" && !tag.to_ascii_lowercase().contains("nomodule") {
                first.insert(file.to_owned());
            }
        }
    }
    first.insert("index.html".to_owned());
    let mut limit = |what: &str, is: usize, key: &str| {
        let most = budget
            .pointer(&format!("/page/{key}"))
            .and_then(Value::as_u64);
        let most = most.unwrap_or(0);
        println!("{what}: {is} of {most}");
        if is as u64 > most {
            wrong.push(format!("{what}: {is} is more than {most} (budget.json)"));
        }
    };
    let mut bytes = 0;
    for name in &first {
        bytes += size(name)?;
    }
    limit("first load, gzip bytes", bytes, "first_load_gzip");
    limit("first load, requests", first.len(), "first_load_requests");
    let mut bytes = 0;
    for name in &all {
        bytes += size(name)?;
        if name.ends_with(".js") && !named.contains(name) {
            limit(name, size(name)?, "lazy_gzip");
        }
    }
    limit("all embedded files, gzip bytes", bytes, "embedded_gzip");
    wrong.extend(named_to_strangers(&out)?);
    wrong
        .is_empty()
        .then_some(())
        .ok_or_else(|| wrong.join("\n"))
}

/// The public files that say which product this is. `public.json` lists what a stranger may
/// load; the build of the page writes it.
fn named_to_strangers(out: &Path) -> Result<Vec<String>, String> {
    let list = std::fs::read_to_string(out.join("public.json"))
        .map_err(|e| format!("ui/out/public.json: {e}"))?;
    let list: Vec<String> =
        serde_json::from_str(&list).map_err(|e| format!("ui/out/public.json: {e}"))?;
    let mut wrong = Vec::new();
    for name in list {
        let name = name.trim_start_matches('/');
        let bytes = std::fs::read(out.join(name)).map_err(|e| format!("ui/out/{name}: {e}"))?;
        let said = |text: &[u8]| text.to_ascii_lowercase().windows(6).any(|w| w == b"wgrest");
        if said(name.as_bytes()) || said(&bytes) {
            wrong.push(format!("ui/out/{name}: a public file says \"wgrest\""));
        }
    }
    Ok(wrong)
}

/// What stands between each `<` and the next `>`.
fn tags(html: &str) -> impl Iterator<Item = &str> {
    html.split('<')
        .skip(1)
        .filter_map(|rest| rest.split_once('>').map(|(tag, _)| tag))
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let (_, rest) = tag.split_once(&format!(" {name}=\""))?;
    rest.split_once('"').map(|(value, _)| value)
}

/// What a `script-src 'self'; style-src 'self'` policy would refuse in this tag.
fn inline(tag: &str) -> Option<&'static str> {
    let low = tag.to_ascii_lowercase();
    let name = low.split_ascii_whitespace().next().unwrap_or("");
    let data = low.contains("type=\"application/json\"");
    if name == "script" && !data && !low.contains(" src=") {
        return Some("inline script");
    }
    if name == "style" {
        return Some("inline style");
    }
    let mut attributes = low.split_ascii_whitespace().skip(1);
    attributes
        .any(|a| a.starts_with("style=") || (a.starts_with("on") && a.contains('=')))
        .then_some("inline handler or style attribute")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{inline, named_to_strangers};

    #[test]
    fn a_public_file_that_says_the_name_is_found() {
        let out = std::env::temp_dir().join(format!("wgrest-public-{}", std::process::id()));
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("door.js"), "title = 'WGRest'").unwrap();
        std::fs::write(out.join("app.js"), "wgrest").unwrap();
        std::fs::write(out.join("style.css"), "p {}").unwrap();
        let none = named_to_strangers(&out);
        std::fs::write(out.join("public.json"), r#"["/door.js","style.css"]"#).unwrap();
        let found = named_to_strangers(&out);
        std::fs::remove_dir_all(&out).unwrap();
        assert!(none.is_err(), "a page without its list");
        assert_eq!(found.map(|f| f.len()), Ok(1));
    }

    #[test]
    fn what_the_policy_refuses_is_found() {
        for tag in [
            "script",
            "style",
            "p style=\"a\"",
            "body onload=\"x()\"",
            "SCRIPT defer",
        ] {
            assert!(inline(tag).is_some(), "{tag}");
        }
        for tag in [
            "script src=\"/a.js\" defer=\"\"",
            "script id=\"d\" type=\"application/json\"",
            "p",
            "/script",
        ] {
            assert!(inline(tag).is_none(), "{tag}");
        }
    }
}

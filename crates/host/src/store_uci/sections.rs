//! The sections of a file of UCI that are ours, taken out of it and put between the others
//! again; and the firewall sections that our interfaces need.

use std::fmt::Write as _;

use wgrest_core::model::{BundleFile, State};

/// Where each section starts: at the blank lines and comments before its `config`. A `config`
/// inside a quoted value is not one.
fn starts(text: &str) -> Vec<usize> {
    let (mut starts, mut lead) = (Vec::new(), None);
    let (mut quote, mut escaped, mut at) = (None, false, 0);
    for line in text.split_inclusive('\n') {
        if quote.is_none() && !escaped {
            let code = line.trim_start();
            if code.is_empty() || code.starts_with('#') {
                lead.get_or_insert(at);
            } else {
                if code.split_whitespace().next() == Some("config") {
                    starts.push(lead.unwrap_or(at));
                }
                lead = None;
            }
        }
        // Follow the quotes, as `uci` reads them; a comment opens none.
        for c in line.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            match (quote, c) {
                (Some(q), _) if c == q => quote = None,
                (Some('"') | None, '\\') => escaped = true,
                (None, '\'' | '"') => quote = Some(c),
                (None, '#') => break,
                _ => {}
            }
        }
        at += line.len();
    }
    starts
}

/// What stands before the first section, and each section with what leads up to it.
fn chunks(text: &str) -> (&str, Vec<&str>) {
    let starts = starts(text);
    let ends = starts.iter().skip(1).copied().chain([text.len()]);
    let sections = starts
        .iter()
        .zip(ends)
        .filter_map(|(&from, to)| text.get(from..to))
        .collect();
    let head = text.get(..starts.first().copied().unwrap_or(text.len()));
    (head.unwrap_or_default(), sections)
}

/// The blank lines and comments that lead up to a section.
fn above(chunk: &str) -> &str {
    let mut at = 0;
    for line in chunk.split_inclusive('\n') {
        let code = line.trim_start();
        if !code.is_empty() && !code.starts_with('#') {
            break;
        }
        at += line.len();
    }
    chunk.get(..at).unwrap_or_default()
}

/// A section without what leads up to it.
fn body(chunk: &str) -> &str {
    chunk
        .get(above(chunk).len()..)
        .unwrap_or_default()
        .trim_end()
}

/// The type and the name in the `config` line.
fn head(chunk: &str) -> (&str, &str) {
    let mut words = body(chunk)
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .map(|w| w.trim_matches(['\'', '"']));
    (
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    )
}

fn is_ours(file: &BundleFile, chunk: &str) -> bool {
    let (kind, name) = head(chunk);
    let named = name.starts_with("wgrest_");
    match file {
        // LuCI names a device that it adds itself as it likes; its type says whose it is.
        BundleFile::UciNetwork => {
            kind.starts_with("wireguard_wgrest_") || (kind == "interface" && named)
        }
        _ => named,
    }
}

fn join<'a>(sections: impl Iterator<Item = &'a str>) -> String {
    let mut out = sections.map(body).collect::<Vec<_>>().join("\n\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Our sections of a file.
pub(super) fn ours(file: &BundleFile, text: &str) -> String {
    join(chunks(text).1.into_iter().filter(|c| is_ours(file, c)))
}

/// The file with `new` in place of our sections; every other byte stays.
pub(super) fn splice(file: &BundleFile, text: &str, new: &str) -> String {
    let (head, sections) = chunks(text);
    let mut out = head.to_owned();
    let mut new = Some(new).filter(|n| !n.is_empty());
    for chunk in sections {
        if !is_ours(file, chunk) {
            out.push_str(chunk);
            continue;
        }
        // A comment above a section of ours is somebody's own.
        let above = above(chunk);
        if above.contains('#') {
            out.push_str(above);
        }
        if let Some(new) = new.take() {
            separate(&mut out);
            out.push_str(new);
        }
    }
    if let Some(new) = new {
        separate(&mut out);
        out.push_str(new);
    }
    out
}

/// A blank line before what is added.
fn separate(out: &mut String) {
    while !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
}

/// The interfaces among our sections of `network`: what netifd has to be told of. A device is
/// given to the kernel by wgrest, and a start of the interface would cut everybody.
pub(super) fn interfaces(text: &str) -> String {
    let all = chunks(text).1.into_iter();
    join(all.filter(|c| head(c).0 == "interface"))
}

/// The zone of each of our networks, its way to the uplink and to the LAN, and its port.
pub(super) fn zones(state: &State) -> String {
    let mut out = String::new();
    for network in &state.networks {
        let name = network.name.as_str();
        // Writing to a `String` cannot fail.
        let _ = write!(
            out,
            "config zone '{name}'\n\toption name '{name}'\n\tlist network '{name}'\n\
             \toption input 'ACCEPT'\n\toption output 'ACCEPT'\n\toption forward 'ACCEPT'\n\n"
        );
        for to in ["wan", "lan"] {
            let _ = write!(
                out,
                "config forwarding '{name}_{to}'\n\toption src '{name}'\n\toption dest '{to}'\n\n"
            );
        }
        if !network.stopped {
            let _ = write!(
                out,
                "config rule '{name}_port'\n\toption name '{name}'\n\toption src 'wan'\n\
                 \toption proto 'udp'\n\toption dest_port '{}'\n\toption target 'ACCEPT'\n\n",
                network.port
            );
        }
    }
    out.truncate(out.trim_end().len());
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

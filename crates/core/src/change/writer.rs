//! The new state to the lines of the files. Every change is the same work: take the bytes to
//! start from, then change, add and remove the settings in which the two states differ.

use std::collections::BTreeMap;

use crate::code::Code;
use crate::conf::doc::{Block, Doc, Field, Kind};
use crate::conf::ini::Ini;
use crate::conf::{self, read, render};
use crate::model::{
    Admission, Bundle, BundleFile, Change, Device, Exit, ExitId, IfName, Network, Refusal, Secret,
    State,
};
use crate::uci::Uci;

fn router(bundle: &Bundle) -> bool {
    bundle.files.keys().any(|f| {
        matches!(
            f,
            BundleFile::UciNetwork | BundleFile::UciWgrest | BundleFile::UciFirewall
        )
    })
}

fn text<'a>(bundle: &'a Bundle, file: &BundleFile) -> &'a str {
    bundle.files.get(file).map_or("", Secret::expose)
}

fn put(bundle: &mut Bundle, file: BundleFile, doc: &dyn Doc) {
    bundle.files.insert(file, Secret::new(doc.to_string()));
}

/// Sets what differs between two lists of the same keys.
fn differ(doc: &mut dyn Doc, at: usize, old: &[Field], new: &[Field]) {
    for field in new {
        let was = old.iter().find(|f| f.key == field.key);
        if was != Some(field) {
            doc.set(at, field);
        }
    }
}

fn off(device: &Device) -> bool {
    !matches!(device.admission, Admission::Active(_))
}

/// One network in a document: the whole of a WireGuard file, or some sections of a router's.
fn network(
    doc: &mut dyn Doc,
    section: &str,
    old: Option<&Network>,
    new: Option<&Network>,
) -> Result<(), Refusal> {
    let mine = |b: &Block| b.net == section;
    let append = |doc: &mut dyn Doc, net: &Network, device: &Device| {
        let fields = render::device(device);
        let name = net.name.as_str();
        doc.append(Kind::Peer, name, device.id.as_str(), off(device), &fields);
    };
    let Some(old) = old else {
        let Some(new) = new else { return Ok(()) };
        let name = new.name.as_str();
        doc.append(Kind::Interface, name, name, false, &render::network(new));
        for device in &new.devices {
            append(doc, new, device);
        }
        return Ok(());
    };
    let blocks = doc.blocks();
    let Some(new) = new else {
        for block in blocks.iter().rev().filter(|b| mine(b)) {
            doc.remove(block.at);
        }
        return Ok(());
    };
    let head = blocks
        .iter()
        .find(|b| mine(b) && b.kind == Kind::Interface && !b.off)
        .ok_or(Code::NotFound)?;
    differ(doc, head.at, &render::network(old), &render::network(new));
    let ranges = (old.address4, old.address6);
    let at: BTreeMap<_, _> = blocks
        .iter()
        .filter(|b| mine(b) && b.kind == Kind::Peer)
        .filter_map(|b| Some((read::device(b, ranges).ok()?.id, b.at)))
        .collect();
    let now: BTreeMap<_, _> = new.devices.iter().map(|d| (&d.id, d)).collect();
    let mut gone = Vec::new();
    for device in &old.devices {
        let block = *at.get(&device.id).ok_or(Code::NotFound)?;
        match now.get(&device.id) {
            None => gone.push(block),
            Some(&after) if after != device => {
                differ(doc, block, &render::device(device), &render::device(after));
                if off(device) != off(after) {
                    doc.switch(block, off(after));
                }
            }
            Some(_) => {}
        }
    }
    gone.sort_unstable();
    for block in gone.into_iter().rev() {
        doc.remove(block);
    }
    for device in &new.devices {
        if !at.contains_key(&device.id) {
            append(doc, new, device);
        }
    }
    Ok(())
}

/// A list of blocks of one kind, told apart by their `Name`.
fn named(doc: &mut dyn Doc, kind: Kind, old: &[Vec<Field>], new: &[Vec<Field>]) {
    let blocks: Vec<usize> = doc
        .blocks()
        .iter()
        .filter(|b| b.kind == kind && !b.off)
        .map(|b| b.at)
        .collect();
    // The name is the first field.
    let name = |fields: &Vec<Field>| fields.first().and_then(|f| f.value.clone());
    if old.len() == new.len() {
        // One may have got another name: they stay where they are.
        for ((was, is), at) in old.iter().zip(new).zip(blocks) {
            differ(doc, at, was, is);
        }
        return;
    }
    for (was, at) in old.iter().zip(&blocks).rev() {
        match new.iter().find(|n| name(n) == name(was)) {
            Some(is) => differ(doc, *at, was, is),
            None => doc.remove(*at),
        }
    }
    for is in new {
        if !old.iter().any(|o| name(o) == name(is)) {
            doc.append(kind, "", "", false, is);
        }
    }
}

fn settings(doc: &mut dyn Doc, old: &State, new: &State) {
    let (was, is) = (render::server(&old.server), render::server(&new.server));
    if was != is {
        let block = doc
            .blocks()
            .into_iter()
            .find(|b| b.kind == Kind::Server && !b.off);
        match block {
            Some(block) => {
                differ(doc, block.at, &was, &is);
                // One that was passed over beside a certificate would count again without it.
                for proxy in is.iter().filter(|f| f.key == "Proxy" && f.value.is_none()) {
                    doc.set(block.at, proxy);
                }
            }
            None => doc.append(Kind::Server, "", "server", false, &is),
        }
    }
    if old.admins != new.admins {
        let all = |s: &State| s.admins.iter().map(render::admin).collect::<Vec<_>>();
        named(doc, Kind::Admin, &all(old), &all(new));
    }
    if old.tokens != new.tokens {
        let all = |s: &State| s.tokens.iter().map(render::token).collect::<Vec<_>>();
        named(doc, Kind::Token, &all(old), &all(new));
    }
}

/// A provider's file as wgrest keeps it: without its commands, and without the mark that some
/// editors put before the first header.
fn without_commands(text: &str) -> String {
    text.trim_start_matches('\u{feff}')
        .split_inclusive('\n')
        .filter(|l| conf::command(l).is_none())
        .collect()
}

fn exits(out: &mut Bundle, old: &State, new: &State) -> Result<(), Refusal> {
    let find = |state: &State, id: ExitId| state.exits.iter().find(|e| e.id() == id).cloned();
    for gone in old.exits.iter().filter(|e| find(new, e.id()).is_none()) {
        out.files.remove(&BundleFile::Exit(gone.id()));
    }
    for exit in &new.exits {
        let file = BundleFile::Exit(exit.id());
        let before = find(old, exit.id());
        if before.as_ref() == Some(exit) {
            continue;
        }
        let mut doc = Ini::new(text(out, &file));
        let kind = match exit {
            Exit::ForestVpn { .. } => Kind::ForestVpn,
            Exit::File { .. } => Kind::Interface,
        };
        match doc.blocks().into_iter().find(|b| b.kind == kind && !b.off) {
            // Only what changed, or all of it where nothing was known of the file.
            Some(block) => {
                let was = before.as_ref().map(render::exit).unwrap_or_default();
                differ(&mut doc, block.at, &was, &render::exit(exit));
            }
            None if kind == Kind::ForestVpn => {
                doc.append(kind, "", "", false, &render::exit(exit));
            }
            None => return Err(Code::NotReady.into()),
        }
        put(out, file, &doc);
    }
    Ok(())
}

fn edit(out: &mut Bundle, old: &State, new: &State) -> Result<(), Refusal> {
    let find =
        |state: &'_ State, name: &IfName| state.networks.iter().find(|n| &n.name == name).cloned();
    let mut names: Vec<&IfName> = old.networks.iter().map(|n| &n.name).collect();
    names.extend(
        new.networks
            .iter()
            .map(|n| &n.name)
            .filter(|n| find(old, n).is_none()),
    );
    let router = router(out);
    for name in names {
        let (was, is) = (find(old, name), find(new, name));
        if was == is {
            continue;
        }
        if router {
            let mut doc = Uci::new(text(out, &BundleFile::UciNetwork))?;
            network(&mut doc, name.as_str(), was.as_ref(), is.as_ref())?;
            put(out, BundleFile::UciNetwork, &doc);
        } else {
            let file = BundleFile::WireGuard(name.clone());
            if is.is_none() {
                out.files.remove(&file);
                continue;
            }
            let mut doc = Ini::new(text(out, &file));
            network(&mut doc, "", was.as_ref(), is.as_ref())?;
            put(out, file, &doc);
        }
    }
    if (&old.server, &old.admins, &old.tokens) != (&new.server, &new.admins, &new.tokens) {
        if router {
            let mut doc = Uci::new(text(out, &BundleFile::UciWgrest))?;
            settings(&mut doc, old, new);
            put(out, BundleFile::UciWgrest, &doc);
        } else {
            let mut doc = Ini::new(text(out, &BundleFile::Settings));
            settings(&mut doc, old, new);
            put(out, BundleFile::Settings, &doc);
        }
    }
    exits(out, old, new)
}

/// Takes a found file's text into the bundle, with the line that makes it ours.
fn take(out: &mut Bundle, file: &IfName, found: Option<&Secret>, new: &State) {
    let name = BundleFile::WireGuard(file.clone());
    let Some(found) = found else {
        out.files.remove(&name);
        return;
    };
    let mut doc = Ini::new(found.expose());
    let head = doc
        .blocks()
        .into_iter()
        .find(|b| b.kind == Kind::Interface && !b.off);
    let net = new.networks.iter().find(|n| &n.name == file);
    if let (Some(head), Some(net), false) = (head, net, conf::ours(found.expose())) {
        for field in render::network(net).iter().filter(|f| f.key == "Adopted") {
            doc.set(head.at, field);
        }
    }
    put(out, name, &doc);
}

/// The bytes a restore starts from: those of the backup where this machine keeps the same
/// kind of files, else only the exits, and everything else is written from the state.
fn backup(here: &Bundle, backup: &Bundle, commands: bool) -> Result<Bundle, Code> {
    let mut out = here.clone();
    out.files.clear();
    let same = router(here) == router(backup);
    for (file, text) in &backup.files {
        if !same && !matches!(file, BundleFile::Exit(_)) {
            continue;
        }
        // A command travels only if this disk has it already, in the same file; otherwise a
        // false backup would put a root command where `wg-quick` runs it.
        let known: Vec<&str> = here
            .files
            .get(file)
            .map(|t| {
                // Only what runs here: a command that is hidden in an off block does not.
                let lines = t.expose().lines();
                let live = lines.filter(|l| !l.trim_start().starts_with('#'));
                live.filter_map(conf::command).collect()
            })
            .unwrap_or_default();
        let kept: String = text
            .expose()
            .split_inclusive('\n')
            .filter(|l| {
                commands
                    || conf::command(l).is_none_or(|c| {
                        let code = c.split('#').next().unwrap_or_default();
                        let value = code.split_once('=').map(|(_, value)| value.trim());
                        value == Some("") || known.contains(&c)
                    })
            })
            .collect();
        out.files.insert(file.clone(), Secret::new(kept));
    }
    if let Some(text) = out.files.get_mut(&BundleFile::UciNetwork) {
        let mut doc = Uci::new(text.expose())?;
        doc.keep_ours();
        *text = Secret::new(doc.to_string());
    }
    if router(here) {
        for file in [BundleFile::UciNetwork, BundleFile::UciWgrest] {
            out.files.entry(file).or_default();
        }
        let firewall = here.files.get(&BundleFile::UciFirewall);
        if let Some(firewall) = firewall {
            out.files.insert(BundleFile::UciFirewall, firewall.clone());
        }
    }
    Ok(out)
}

/// Edits the files of a bundle so that they say the new state. A bundle with a `uci/` name in
/// it, even with an empty text, is a router's and is written as UCI.
pub fn write(raw: &Bundle, old: &State, new: &State, what: &Change) -> Result<Bundle, Refusal> {
    let mut out = raw.clone();
    let base = match what {
        // The accepted bytes are what goes back to the disk.
        Change::Undo { .. } => return Ok(out),
        Change::Adopt { file, found } | Change::Apply { file, found, .. } => {
            take(&mut out, file, found.text.as_ref(), new);
            Some(conf::state(&out).0)
        }
        Change::Restore { bundle, commands } => {
            out = backup(raw, bundle, *commands)?;
            Some(conf::state(&out).0)
        }
        Change::AddExit(crate::model::NewExit::File(exit)) => {
            let added = new
                .exits
                .iter()
                .find(|e| !old.exits.iter().any(|o| o.id() == e.id()));
            if let Some(added) = added {
                let text = without_commands(exit.file.expose());
                out.files
                    .insert(BundleFile::Exit(added.id()), Secret::new(text));
            }
            None
        }
        Change::EditExit { id, edit, .. } => {
            let mut before = old.clone();
            if let Some(file) = &edit.file {
                let text = without_commands(file.expose());
                out.files.insert(BundleFile::Exit(*id), Secret::new(text));
                // The new text says nothing of us yet.
                before.exits.retain(|e| e.id() != *id);
            }
            Some(before)
        }
        _ => None,
    };
    edit(&mut out, base.as_ref().unwrap_or(old), new)?;
    Ok(out)
}

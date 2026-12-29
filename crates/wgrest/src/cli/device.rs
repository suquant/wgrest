//! `wgrest device`. A key for a new device is made here, and only its public half is sent.

use std::fs::File;
use std::io::Read as _;

use qrcodegen::{QrCode, QrCodeEcc};

use wgrest_core::code::Code;
use wgrest_core::model::{Change, DeviceId, ExitRef, KeyOrLink, Name, NewDevice, Secret, Who};
use wgrest_core::tunnel::{base64_key, PublicKey, SecretKey};
use wgrest_core::wire::{
    AdmissionDoc, ChangeAsk, ClientKind, DeviceDoc, DeviceState, Do, Document, LiveDevice, Read,
    StateDoc, WrittenObject, KEY_GAP,
};

use super::shell::{Args, Done, Fail, Shell};
use super::words;

pub const USAGE: &str = "wgrest device [list]
wgrest device add <name> [--link | --public-key <key>] [--network <net>] [--person <person>]
              [--note <text>] [--exit <exit>] [--ends <YYYY-MM-DD>]
wgrest device show|file|replace|link|cancel-link <name or id> [--link | --public-key <key>]
wgrest device pause|resume|remove <name or id>
wgrest device pause|resume|remove --person <person>";

const OPTIONS: &[&str] = &[
    "--link",
    "--public-key",
    "--network",
    "--person",
    "--note",
    "--exit",
    "--ends",
    "--yes",
];

pub fn run(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, OPTIONS, USAGE)?;
    let words: Vec<&str> = args.words.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["list"] => list(shell),
        ["add", name] => add(shell, &args, name),
        ["show", name] => show(shell, name),
        ["file", name] => file(shell, name),
        ["replace", name] => replace(shell, &args, name),
        ["link", name] => {
            let id = id(shell, name)?;
            change(shell, &args, Change::NewLink(id), None)
        }
        ["cancel-link", name] => {
            let id = id(shell, name)?;
            change(shell, &args, Change::CancelLink(id), None)
        }
        [verb @ ("pause" | "resume" | "remove"), name @ ..] => {
            let who = match (name, args.get("--person")) {
                ([], Some(person)) => Who::Person(person.to_owned()),
                ([name], None) => Who::Device(id(shell, name)?),
                _ => return Err(Fail::Usage(USAGE)),
            };
            let what = match *verb {
                "pause" => Change::Pause(who),
                "resume" => Change::Resume(who),
                _ => Change::Remove(who),
            };
            change(shell, &args, what, None)?;
            if *verb == "remove" {
                shell.say("Older backups still contain it.")?;
            }
            Ok(())
        }
        _ => Err(Fail::Usage(USAGE)),
    }
}

pub fn id(shell: &mut Shell, name: &str) -> Result<DeviceId, Fail> {
    let state = shell.state()?;
    Ok(find(&state, name)?.id.clone())
}

/// The device of this id, or the only one of this name.
pub fn find<'a>(state: &'a StateDoc, name: &str) -> Result<&'a DeviceDoc, Fail> {
    if let Some(device) = state.devices.iter().find(|d| d.id.to_string() == name) {
        return Ok(device);
    }
    let name = name.to_lowercase();
    let mut found = state
        .devices
        .iter()
        .filter(|d| d.name.as_str().to_lowercase() == name);
    match (found.next(), found.next()) {
        (Some(device), None) => Ok(device),
        (None, _) => Err(Code::NotFound.into()),
        _ => Err(Fail::Said(format!(
            "More than one device has this name. Use its id from `{}`.",
            words::command(state.server.container, "device")
        ))),
    }
}

fn standing(admission: &AdmissionDoc, live: Option<&LiveDevice>, now: u64) -> String {
    match (admission, live.map(|l| (&l.state, l.handshake))) {
        (AdmissionDoc::Paused { .. }, _) => "Paused".to_owned(),
        (AdmissionDoc::Ended { .. }, _) => "Ended".to_owned(),
        (AdmissionDoc::Waiting { .. }, _) => "Waiting for its setup link".to_owned(),
        (_, Some((DeviceState::Online, _))) => "Online".to_owned(),
        (_, Some((DeviceState::Paused, _))) => "Paused".to_owned(),
        (_, Some((DeviceState::Ended, _))) => "Ended".to_owned(),
        (_, Some((DeviceState::NoInternet { reason, values }, _))) => {
            format!("No internet: {}", words::sentence(*reason, values))
        }
        (_, Some((DeviceState::LastSeen, Some(at)))) => {
            let ago = now.saturating_sub(at);
            match ago {
                0..=5999 => format!("Last seen {} min ago", ago / 60),
                6000..=172_799 => format!("Last seen {} h ago", ago / 3600),
                _ => format!("Last seen {} days ago", ago / 86400),
            }
        }
        _ => "Never connected".to_owned(),
    }
}

fn list(shell: &mut Shell) -> Done {
    let state = shell.state()?;
    let live = shell.live()?;
    if state.devices.is_empty() {
        let add = words::command(state.server.container, "device add <name>");
        return shell.say(format_args!("No device yet. Add one with `{add}`."));
    }
    for d in &state.devices {
        let address = d.address4.map(|a| a.to_string()).unwrap_or_default();
        let person = d.person.as_ref().map(|p| p.as_str()).unwrap_or("-");
        let standing = standing(&d.admission, live.devices.get(&d.id), live.at);
        shell.say(format_args!(
            "{}  {}  {person}  {address}  {standing}",
            d.id,
            d.name.as_str()
        ))?;
    }
    Ok(())
}

fn show(shell: &mut Shell, name: &str) -> Done {
    let state = shell.state()?;
    let live = shell.live()?;
    let d = find(&state, name)?;
    let seen = live.devices.get(&d.id);
    shell.say(format_args!("{} ({})", d.name.as_str(), d.id))?;
    shell.say(standing(&d.admission, seen, live.at))?;
    shell.say(format_args!("Network: {}", d.network))?;
    shell.say(format_args!("Exit: {}", d.exit))?;
    let six = d
        .address6
        .filter(|_| state.server.ipv6 && !state.server.no_ipv6);
    for address in [d.address4.map(Into::into), six.map(Into::into)] {
        let address: Option<std::net::IpAddr> = address;
        if let Some(address) = address {
            shell.say(format_args!("Address: {address}"))?;
        }
    }
    if let Some(person) = &d.person {
        shell.say(format_args!("Person: {}", person.as_str()))?;
    }
    if let Some(note) = &d.note {
        shell.say(format_args!("Note: {}", note.as_str()))?;
    }
    if let Some(ends) = d.ends {
        shell.say(format_args!("Ends: {}", words::time(ends)))?;
    }
    Ok(())
}

/// The file of a device; its private key stays where it was made.
fn file(shell: &mut Shell, name: &str) -> Done {
    let device = id(shell, name)?;
    let client = ClientKind::Wireguard;
    match shell.doc(Read::DeviceFile { device, client })? {
        Document::DeviceFile(found) => shell.say(found.file.expose()),
        _ => Err(Code::KeeperAway.into()),
    }
}

/// A new key pair, clamped as `wg genkey` does.
fn new_key() -> Result<(SecretKey, PublicKey), Fail> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    let secret = SecretKey::new(bytes);
    let public = secret.public()?;
    Ok((secret, public))
}

/// Where the key of an add or a replace comes from: given, a link, or made here.
fn key(args: &Args) -> Result<(KeyOrLink, Option<SecretKey>), Fail> {
    match (args.has("--link"), args.get("--public-key")) {
        (true, None) => Ok((KeyOrLink::Link, None)),
        (false, Some(text)) => {
            let bytes = wgrest_core::tunnel::parse_base64_key(text)?;
            Ok((KeyOrLink::Key(PublicKey::new(bytes)?), None))
        }
        (false, None) => {
            let (secret, public) = new_key()?;
            Ok((KeyOrLink::Key(public), Some(secret)))
        }
        _ => Err(Fail::Usage(USAGE)),
    }
}

fn add(shell: &mut Shell, args: &Args, name: &str) -> Done {
    let (key, secret) = key(args)?;
    let ends = args
        .get("--ends")
        .map(|d| words::date(d).ok_or(Fail::Usage(USAGE)))
        .transpose()?;
    let new = NewDevice {
        name: name.parse::<Name>()?,
        network: args.read("--network")?,
        person: args.read("--person")?,
        note: args.read("--note")?,
        access: Default::default(),
        dns: Default::default(),
        exit: match args.get("--exit") {
            None => None,
            Some("direct") => Some(ExitRef::Direct),
            Some(exit) => Some(ExitRef::Via(super::exit::find(shell, exit)?)),
        },
        ends,
        site_lan: Vec::new(),
        key,
    };
    change(shell, args, Change::AddDevice(new), secret)
}

fn replace(shell: &mut Shell, args: &Args, name: &str) -> Done {
    let id = id(shell, name)?;
    let (key, secret) = key(args)?;
    change(shell, args, Change::Replace { id, key }, secret)
}

/// Sends one change and shows what the device needs now.
fn change(shell: &mut Shell, args: &Args, change: Change, secret: Option<SecretKey>) -> Done {
    let confirm_now = args.has("--yes");
    let written = shell.write(Do::Change(ChangeAsk {
        change,
        confirm_now,
    }))?;
    let Some(WrittenObject::Device {
        device, file, link, ..
    }) = &written.object
    else {
        return shell.say("Done.");
    };
    shell.say(format_args!(
        "Done: {} ({}).",
        device.name.as_str(),
        device.id
    ))?;
    if let Some(link) = link {
        let base = super::other::base_url(&shell.state()?.server);
        shell.say("Send this link; it works once and for 24 hours:")?;
        shell.say(format_args!("{base}/setup#{}", link.expose()))?;
    }
    if let (Some(file), Some(secret)) = (file, secret) {
        let key = Secret::new(base64_key(secret.expose()));
        let text = Secret::new(file.expose().replace(KEY_GAP, key.expose()));
        shell.say("Scan this in the WireGuard app, or use the text below. It is shown once.")?;
        shell.say(code(text.expose())?)?;
        shell.say(text.expose())?;
    }
    Ok(())
}

/// The text as a QR code, two rows to a line, black on white whatever the terminal's colours.
pub fn code(text: &str) -> Result<String, Fail> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Low).map_err(|_| Code::TooLarge)?;
    let mut out = String::new();
    let border = 2;
    for y in (-border..qr.size() + border).step_by(2) {
        out.push_str("\x1b[30;47m");
        for x in -border..qr.size() + border {
            out.push(match (qr.get_module(x, y), qr.get_module(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push_str("\x1b[0m\n");
    }
    Ok(out)
}

//! `wgrest network`, `down`, `apply`, `confirm`: the WireGuard networks and their files.

use wgrest_core::code::Code;
use wgrest_core::model::{Change, Etag, IfName, NetworkEdit, NewNetwork};
use wgrest_core::wire::{
    AdoptAsk, ChangeAsk, ConfirmAsk, Do, Document, FileSeen, FoundDoc, NetworkDoc, Read, StateDoc,
};

use super::shell::{Args, Done, Fail, Shell};
use super::words;

pub const USAGE: &str = "wgrest network [list]
wgrest network add [--title <text>] [--port <port>] [--range <range>] [--mtu <mtu>]
               [--engine wireguard|fvpnq] [--yes]
wgrest network set <net> [--title <text>] [--port <port>] [--range <range>] [--mtu <mtu>]
               [--engine wireguard|fvpnq] [--yes]
wgrest network start|stop|remove|file <net> [--yes]
wgrest network adopt <net>";
pub const DOWN_USAGE: &str = "wgrest down <net> [--yes]";
pub const APPLY_USAGE: &str = "wgrest apply [<net> [--undo]]";

const OPTIONS: &[&str] = &["--title", "--port", "--range", "--mtu", "--engine", "--yes"];

/// The settings of an add or a set, read by their own rules.
struct Settings {
    title: Option<wgrest_core::model::Name>,
    port: Option<u16>,
    range: Option<wgrest_core::tunnel::IpNet>,
    mtu: Option<u16>,
    engine: Option<wgrest_core::model::EngineKind>,
}

fn settings(args: &Args) -> Result<Settings, Fail> {
    let range = args
        .get("--range")
        .map(|text| serde_json::from_value(text.into()).map_err(|_| Fail::from(Code::RangeInvalid)))
        .transpose()?;
    let engine = args
        .get("--engine")
        .map(|text| serde_json::from_value(text.into()).map_err(|_| Fail::Usage(USAGE)))
        .transpose()?;
    Ok(Settings {
        title: args.read("--title")?,
        port: args.number("--port", Code::PortInvalid)?,
        range,
        mtu: args.number("--mtu", Code::BadRequest)?,
        engine,
    })
}

pub fn run(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, OPTIONS, USAGE)?;
    let words: Vec<&str> = args.words.iter().map(String::as_str).collect();
    let yes = args.has("--yes");
    match words.as_slice() {
        [] | ["list"] => list(shell),
        ["add"] => {
            let s = settings(&args)?;
            let new = NewNetwork {
                title: s.title,
                port: s.port,
                range: s.range,
                mtu: s.mtu,
                lan: Default::default(),
                engine: s.engine.unwrap_or_default(),
            };
            change(shell, Change::AddNetwork(new), yes)
        }
        ["set", name] => {
            let s = settings(&args)?;
            let state = shell.state()?;
            let net = find(&state, name)?;
            let edit = NetworkEdit {
                title: s.title.map(Some),
                port: s.port,
                range: s.range,
                mtu: s.mtu.map(Some),
                lan: None,
                engine: s.engine,
            };
            let what = Change::EditNetwork {
                name: net.name.clone(),
                etag: Etag::Is(net.etag),
                edit,
            };
            change(shell, what, yes)
        }
        [verb @ ("start" | "stop" | "remove"), name] => {
            let name: IfName = name.parse()?;
            let what = match *verb {
                "start" => Change::Start(name),
                "stop" => Change::Stop(name),
                _ => Change::RemoveNetwork(name),
            };
            change(shell, what, yes)
        }
        ["file", name] => match shell.doc(Read::NetworkFile(name.parse()?))? {
            Document::NetworkFile(text) => shell.say(text),
            _ => Err(Code::KeeperAway.into()),
        },
        ["adopt", name] => adopt(shell, name.parse()?),
        _ => Err(Fail::Usage(USAGE)),
    }
}

pub fn down(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--yes"], DOWN_USAGE)?;
    let [name] = args.words.as_slice() else {
        return Err(Fail::Usage(DOWN_USAGE));
    };
    change(shell, Change::Stop(name.parse()?), args.has("--yes"))
}

fn find<'a>(state: &'a StateDoc, name: &str) -> Result<&'a NetworkDoc, Fail> {
    state
        .networks
        .iter()
        .find(|n| n.name.to_string() == name)
        .ok_or_else(|| Code::NotFound.into())
}

fn change(shell: &mut Shell, change: Change, confirm_now: bool) -> Done {
    shell.write(Do::Change(ChangeAsk {
        change,
        confirm_now,
    }))?;
    shell.say("Done.")
}

fn list(shell: &mut Shell) -> Done {
    for n in shell.state()?.networks {
        let title = n.title.as_ref().map_or("-", |t| t.as_str());
        let stopped = if n.stopped { "  stopped" } else { "" };
        shell.say(format_args!(
            "{}  {title}  UDP {}  {}{stopped}",
            n.name, n.port, n.address4
        ))?;
    }
    Ok(())
}

fn found(shell: &mut Shell, name: IfName) -> Result<Box<FoundDoc>, Fail> {
    match shell.doc(Read::File(name))? {
        Document::File(file) => Ok(file),
        _ => Err(Code::KeeperAway.into()),
    }
}

fn looked_after(shell: &mut Shell, name: &IfName) -> Result<bool, Fail> {
    Ok(shell.state()?.networks.iter().any(|n| &n.name == name))
}

/// Looks after a file that was found; its commands are shown and never run.
fn adopt(shell: &mut Shell, name: IfName) -> Done {
    // What is asked for is so already, as with a start of what runs.
    if looked_after(shell, &name)? {
        shell.say(format_args!("wgrest already looks after {name}."))?;
        if found(shell, name.clone()).is_ok() {
            let container = shell.state()?.server.container;
            let apply = words::command(container, &format!("apply {name}"));
            shell.say(format_args!("Its file was changed outside: `{apply}`"))?;
        }
        return Ok(());
    }
    let file = found(shell, name.clone())?;
    for command in &file.commands {
        shell.say(format_args!("Kept, never run: {}", words::clean(command)))?;
    }
    shell.write(Do::Adopt(AdoptAsk {
        file: name,
        seen_commands: file.commands,
        confirm_now: false,
    }))?;
    shell.say("Done.")
}

fn edits(shell: &mut Shell, file: &FoundDoc) -> Done {
    if let Some(broken) = &file.broken {
        let mut values = wgrest_core::code::Values::new();
        values.insert(
            "file".to_owned(),
            wgrest_core::code::Value::Text(broken.file.clone()),
        );
        values.insert(
            "line".to_owned(),
            wgrest_core::code::Value::Number(broken.line.into()),
        );
        shell.say(words::sentence(broken.code, &values))?;
    }
    for edit in &file.edits {
        let kind = serde_json::to_value(edit.kind).unwrap_or_default();
        let kind = kind.as_str().unwrap_or_default().replace('_', " ");
        let name = edit.name.as_deref().unwrap_or_default();
        shell.say(format_args!("{}: {kind} {}", file.file, words::clean(name)))?;
    }
    Ok(())
}

/// Takes over an edit made outside, or writes the accepted file back with `--undo`.
pub fn apply(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--undo"], APPLY_USAGE)?;
    match args.words.as_slice() {
        [] => {
            let Document::Files(files) = shell.doc(Read::Files)? else {
                return Err(Code::KeeperAway.into());
            };
            if files.is_empty() {
                return shell.say("Nothing was changed outside wgrest.");
            }
            let container = shell.state()?.server.container;
            for file in &files {
                let (what, args) = if file.ours {
                    ("changed outside", "apply")
                } else {
                    ("found on this server", "network adopt")
                };
                let command = words::command(container, args);
                shell.say(format_args!(
                    "{}  {what}: `{command}` {}",
                    file.file, file.file
                ))?;
                edits(shell, file)?;
            }
            Ok(())
        }
        [name] => {
            let name: IfName = name.parse()?;
            let file = match found(shell, name.clone()) {
                // A network with nothing found has the file that was accepted.
                Err(_) if looked_after(shell, &name)? => {
                    return shell.say("Nothing was changed outside wgrest.");
                }
                file => file?,
            };
            edits(shell, &file)?;
            // A deleted file has no text to have seen.
            let seen = file.seen.ok_or(Code::ChangedOnDisk)?;
            let ask = FileSeen {
                file: name,
                seen,
                confirm_now: false,
            };
            let act = if args.has("--undo") {
                Do::Undo(ask)
            } else {
                Do::Apply(ask)
            };
            shell.write(act)?;
            shell.say("Done.")
        }
        _ => Err(Fail::Usage(APPLY_USAGE)),
    }
}

/// Keeps the change that waits.
pub fn confirm(shell: &mut Shell, rest: &[String]) -> Done {
    if !rest.is_empty() {
        return Err(Fail::Usage("wgrest confirm"));
    }
    let id = shell.live()?.confirm.ok_or(Code::ConfirmGone)?.id;
    shell.write(Do::Confirm(ConfirmAsk { id }))?;
    shell.say("Kept.")
}

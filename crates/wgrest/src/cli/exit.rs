//! `wgrest exit`: where the internet traffic of devices leaves.

use wgrest_core::code::{Code, Values};
use wgrest_core::model::{
    Change, ExitId, NewExit, NewFileExit, NewForestVpnExit, Secret, WhenDown,
};
use wgrest_core::wire::{Answer, ChangeAsk, Do, ExitState, ForestVpnAsk, WrittenObject};

use super::shell::{Args, Done, Fail, Shell};
use super::words;

pub const USAGE: &str = "wgrest exit [list]
wgrest exit add <name> <file> [--direct]
wgrest exit remove <name or id>
wgrest exit forestvpn <place> [--direct] [--yes]
wgrest exit pair | link | unlink
wgrest exit apps [on [--yes] | off]";

pub fn run(shell: &mut Shell, rest: &[String]) -> Done {
    let args = Args::parse(rest, &["--direct", "--yes"], USAGE)?;
    // Without it devices get no internet while the exit does not answer.
    let when_down = if args.has("--direct") {
        WhenDown::Direct
    } else {
        WhenDown::Block
    };
    let spend_connection = args.has("--yes");
    let words: Vec<&str> = args.words.iter().map(String::as_str).collect();
    // Nothing of ForestVPN's router part is here: no code is asked for, no account taken.
    if matches!(words.as_slice(), ["pair"] | ["link"]) && shell.state()?.server.openwrt {
        return Err(Code::PackageOwnsRouting.into());
    }
    match words.as_slice() {
        [] | ["list"] => list(shell),
        ["add", name, path] => {
            let new = NewExit::File(NewFileExit {
                name: name.parse()?,
                file: Secret::new(std::fs::read_to_string(path)?),
                when_down,
                devices: Vec::new(),
            });
            change(shell, Change::AddExit(new))
        }
        ["remove", name] => {
            let id = find(shell, name)?;
            change(shell, Change::RemoveExit(id))
        }
        ["forestvpn", place] => {
            let new = NewExit::ForestVpn(NewForestVpnExit {
                location: place.parse()?,
                when_down,
                devices: Vec::new(),
                spend_connection,
            });
            change(shell, Change::AddExit(new))
        }
        ["pair"] => match shell.ask(Do::Forestvpn(ForestVpnAsk::Pair))? {
            Answer::Pairing(pair) => {
                shell.say(format_args!("Open: {}", words::clean(&pair.open)))?;
                shell.say(format_args!("Code: {}", words::clean(pair.code.expose())))?;
                shell.say(format_args!("It works until {}.", words::time(pair.until)))
            }
            _ => Err(Code::KeeperAway.into()),
        },
        ["link"] => {
            shell.say("Account number:")?;
            let number = shell.secret()?;
            shell.write(Do::Forestvpn(ForestVpnAsk::Link(number)))?;
            shell.say("Linked.")
        }
        ["unlink"] => {
            shell.write(Do::Forestvpn(ForestVpnAsk::Unlink))?;
            shell.say("Unlinked.")
        }
        ["apps"] => apps(shell),
        ["apps", to @ ("on" | "off")] => {
            let on = *to == "on";
            change(
                shell,
                Change::ForestVpnApps {
                    on,
                    spend_connection,
                },
            )
        }
        _ => Err(Fail::Usage(USAGE)),
    }
}

/// The exit of this id or name; `forestvpn` is the one without a name.
pub(super) fn find(shell: &mut Shell, name: &str) -> Result<ExitId, Fail> {
    let state = shell.state()?;
    state
        .exits
        .iter()
        .find(|e| e.id.to_string() == name || e.name.as_ref().is_some_and(|n| n.as_str() == name))
        .map(|e| e.id)
        .ok_or_else(|| Code::NotFound.into())
}

fn change(shell: &mut Shell, change: Change) -> Done {
    let written = shell.write(Do::Change(ChangeAsk {
        change,
        confirm_now: false,
    }))?;
    if let Some(WrittenObject::Exit { notes, .. }) = &written.object {
        for note in notes {
            shell.say(words::sentence(note.code, &note.values))?;
        }
    }
    shell.say("Done.")
}

fn list(shell: &mut Shell) -> Done {
    let state = shell.state()?;
    let live = shell.live()?;
    shell.say("direct  Direct  the server's own address")?;
    for exit in &state.exits {
        let name = exit.name.as_ref().map_or("ForestVPN", |n| n.as_str());
        let standing = match live.exits.get(&exit.id) {
            Some(ExitState::Open { .. }) => "answers".to_owned(),
            Some(ExitState::Connecting) => words::sentence(Code::ExitConnecting, &Values::new()),
            Some(ExitState::NoAnswer { .. }) => words::sentence(Code::ExitNoAnswer, &Values::new()),
            Some(ExitState::UsedUp { until }) => {
                format!(
                    "used up until {}",
                    until.map_or("later".to_owned(), words::time)
                )
            }
            Some(ExitState::Refused { .. }) => "refused".to_owned(),
            Some(ExitState::Off) | None => "off".to_owned(),
        };
        shell.say(format_args!("{}  {name}  {standing}", exit.id))?;
    }
    apps(shell)
}

/// Whether the ForestVPN apps of the account can use this server.
fn apps(shell: &mut Shell) -> Done {
    let live = shell.live()?;
    let Some(apps) = &live.apps else {
        return shell.say("ForestVPN apps: off");
    };
    let state = serde_json::to_value(apps.state).unwrap_or_default();
    let state = state.as_str().unwrap_or_default().replace('_', " ");
    shell.say(format_args!(
        "ForestVPN apps: on, {state}, app devices on it: {}",
        apps.using
    ))?;
    match apps.reason {
        Some(reason) => shell.say(words::sentence(reason, &Values::new())),
        None => Ok(()),
    }
}

//! `wgrest exit`: where the internet traffic of devices leaves.

use std::time::{SystemTime, UNIX_EPOCH};

use wgrest_core::code::{Code, Values};
use wgrest_core::model::{
    Change, ExitId, NewExit, NewFileExit, NewForestVpnExit, Secret, WhenDown,
};
use wgrest_core::wire::{
    Answer, ChangeAsk, Do, ExitState, ForestVpnAsk, RefusedChange, Tier, WrittenObject,
};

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
    if let Some(account) = &live.forestvpn {
        if let Some(change) = &account.refused_change {
            let free = account.tier != Some(Tier::Premium);
            let city = account.city.as_deref();
            let direct = (state.exits.iter())
                .any(|e| e.id == ExitId::ForestVpn && e.when_down == WhenDown::Direct);
            let exit = live.exits.get(&ExitId::ForestVpn);
            let stays = matches!(exit, Some(ExitState::Open { .. } | ExitState::Off));
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            let now = now.unwrap_or_default().as_secs();
            let container = state.server.container;
            shell.say(refused(change, city, free, direct, container, stays, now))?;
        }
    }
    apps(shell)
}

/// What became of a choice of place that ForestVPN refused. `stays`: the exit is open, or no
/// device uses it, so it can be said that it stays where it is.
fn refused(
    change: &RefusedChange,
    city: Option<&str>,
    free: bool,
    direct: bool,
    container: bool,
    stays: bool,
    now: u64,
) -> String {
    let place = words::clean(&change.location.to_string());
    let why = match change.code.as_str() {
        "cp.quota_exceeded" | "cp.data_cap_reached" if free => {
            "ForestVPN Free is used up for now".to_owned()
        }
        "cp.quota_exceeded" | "cp.data_cap_reached" => "the plan's limit is used up".to_owned(),
        code => format!("ForestVPN refused it ({})", words::clean(code)),
    };
    let stays = stays.then(|| {
        let at = city.map_or("where it was".to_owned(), |c| {
            format!("in {}", words::clean(c))
        });
        format!(" The exit stays {at} for now")
    });
    let mut said = format!("{place} could not be used: {why}.");
    match change.again {
        Some(at) => {
            let when = if at > now {
                format!("at {}", words::time(at))
            } else {
                "as soon as the exit runs".to_owned()
            };
            let stays = stays.map_or(" ".to_owned(), |s| format!("{s}, and "));
            said += &format!("{stays}wgrest tries {place} again {when}.");
        }
        None => {
            // The exit is replaced as a whole: what it does while down has to be said again.
            let direct = if direct { " --direct" } else { "" };
            let again = format!("exit forestvpn {place}{direct} --yes");
            let again = words::command(container, &again);
            let stays = stays.map_or(String::new(), |s| format!("{s}."));
            said += &format!("{stays} To try again: {again}");
        }
    }
    said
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

#[cfg(test)]
mod tests {
    use super::*;

    fn change(code: &str, again: Option<u64>) -> RefusedChange {
        RefusedChange {
            location: "smart".parse().unwrap(),
            code: code.to_owned(),
            again,
        }
    }

    #[test]
    fn a_refused_place_is_said_with_where_the_exit_stays_and_what_comes_next() {
        const AT: u64 = 1_800_000_000;
        let quota = change("cp.quota_exceeded", Some(AT));
        assert_eq!(
            refused(&quota, Some("Amsterdam"), true, false, false, true, AT - 1),
            "smart could not be used: ForestVPN Free is used up for now. The exit stays in Amsterdam \
             for now, and wgrest tries smart again at 2027-01-15 08:00 UTC."
        );
        // Used up, down or connecting: nothing is said of where the exit stays.
        assert_eq!(
            refused(&quota, Some("Amsterdam"), true, false, false, false, AT - 1),
            "smart could not be used: ForestVPN Free is used up for now. wgrest tries smart again \
             at 2027-01-15 08:00 UTC."
        );
        // The engine was down at that time: it is not said as if it were still to come.
        assert_eq!(
            refused(&quota, Some("Amsterdam"), true, false, false, false, AT),
            "smart could not be used: ForestVPN Free is used up for now. wgrest tries smart again \
             as soon as the exit runs."
        );
        assert_eq!(
            refused(
                &change("cp.data_cap_reached", None),
                None,
                false,
                false,
                false,
                true,
                AT
            ),
            "smart could not be used: the plan's limit is used up. The exit stays where it was for \
             now. To try again: wgrest exit forestvpn smart --yes"
        );
        assert_eq!(
            refused(
                &change("cp.client_too_old", None),
                Some("Amsterdam"),
                false,
                false,
                false,
                false,
                AT
            ),
            "smart could not be used: ForestVPN refused it (cp.client_too_old). To try again: \
             wgrest exit forestvpn smart --yes"
        );

        // Without --direct the command would also change what happens when the exit is down.
        let change = change("cp.client_too_old", None);
        assert!(refused(&change, None, true, true, false, true, AT)
            .ends_with("To try again: wgrest exit forestvpn smart --direct --yes"));
    }
}

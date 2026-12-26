//! The sentences of the shell: `api/words.json` for every code, and how times and states read.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use wgrest_core::code::{Code, Value, Values};

const WORDS: &str = include_str!("../../../../api/words.json");

fn words() -> &'static BTreeMap<String, String> {
    static ALL: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    ALL.get_or_init(|| serde_json::from_slice(WORDS.as_bytes()).unwrap_or_default())
}

/// What stands in a sentence when the keeper sent no value for a place in it.
fn missing(key: &str) -> &'static str {
    match key {
        "name" | "person" | "by" => "something",
        "range" => "a range",
        "time" | "until" => "later",
        "retry_in" => "a few",
        "file" => "the file",
        _ => "?",
    }
}

fn shown(key: &str, value: Option<&Value>) -> String {
    match value {
        Some(Value::Number(at)) if matches!(key, "time" | "until" | "since") => time(*at),
        Some(Value::Number(n)) => n.to_string(),
        // A name from a file or a device must not steer the terminal.
        Some(Value::Text(text)) => clean(text),
        None => missing(key).to_owned(),
    }
}

/// The text without control characters.
pub fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// A command as it is typed; in a container from the host (docs/install.md, "Container").
pub fn typed(container: bool, command: &str) -> String {
    if container {
        format!("docker compose exec wgrest {command}")
    } else {
        command.to_owned()
    }
}

/// A command of wgrest as it is typed; `args` is what follows its name.
pub fn command(container: bool, args: &str) -> String {
    typed(container, &format!("wgrest {args}"))
}

/// The command that gives the server its address: the variable goes to where it runs.
pub fn give_address(container: bool) -> &'static str {
    if container {
        "docker compose exec -e WGREST_ADDRESS=vpn.example.net wgrest wgrest init"
    } else {
        "WGREST_ADDRESS=vpn.example.net wgrest init"
    }
}

/// The sentence of a code with its values in place.
pub fn sentence(code: Code, values: &Values) -> String {
    let Some(mut rest) = words().get(code.as_str()).map(String::as_str) else {
        return format!("That did not work. Nothing was changed. ({code})");
    };
    let mut out = String::new();
    while let Some((before, after)) = rest.split_once('{') {
        let Some((key, after)) = after.split_once('}') else {
            break;
        };
        out.push_str(before);
        out.push_str(&shown(key, values.get(key)));
        rest = after;
    }
    out.push_str(rest);
    if code == Code::AddressNeeded {
        out.push_str(" For example: ");
        out.push_str(give_address(values.contains_key("container")));
    }
    if code == Code::NoNetwork {
        let container = values.contains_key("container");
        let add = command(container, "network add");
        let adopt = command(container, "network adopt <name>");
        out.push_str(&format!(" Run: {add}, or {adopt}"));
    }
    out
}

/// Unix time as `2026-12-24 14:02 UTC`.
pub fn time(at: u64) -> String {
    let (days, seconds) = (at / 86400, at % 86400);
    // The civil date of a day count, after Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        seconds / 3600,
        seconds / 60 % 60
    )
}

/// `YYYY-MM-DD` as the unix time its day starts.
pub fn date(text: &str) -> Option<u64> {
    let mut parts = text.split('-').map(|p| p.parse::<u64>().ok());
    let (y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
    if parts.next().is_some() || !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let y = y - u64::from(m <= 2);
    let (era, yoe) = (y / 400, y % 400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let at = (era * 146_097 + doe - 719_468) * 86400;
    // A day that the month does not have comes back as another date.
    time(at).starts_with(text).then_some(at)
}

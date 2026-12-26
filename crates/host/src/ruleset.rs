//! What the programs of the firewalls said, kept while the kernel's rules are the same: to ask
//! them again every 30 s costs more than all else that runs at rest.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::netlink;
use crate::sys::{self, Output, Pass};

/// The kernel's number of its nftables rules, and in which ten minutes since boot it was read.
pub(crate) type Generation = (u32, u64);

/// A program's words with its arguments, and the generation of the rules it spoke of.
type Said = BTreeMap<String, (Generation, Option<String>)>;

/// A few changes do not move the number, as when a program that owns a table ends and the kernel
/// takes the table away: no answer is kept for longer than this.
const KEPT: Duration = Duration::from_secs(600);

/// A longer answer is asked for each time, as the memory for it would never be free.
const LONGEST: usize = 64 * 1024;

fn numbered(rules: u32, boot: Duration) -> Generation {
    (rules, boot.as_secs() / KEPT.as_secs())
}

/// The present generation, which a change of the rules moves on; none where a change can go
/// unnoticed: no answer, or tables of the old iptables, which the kernel does not count.
pub(crate) fn generation() -> Option<Generation> {
    let old = ["/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"];
    // Not there: the old iptables is not in this kernel. Not readable: it may be in use.
    let used = old.iter().any(|path| match std::fs::read_to_string(path) {
        Ok(tables) => !tables.is_empty(),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    });
    let rules = netlink::nft_generation().ok().filter(|_| !used)?;
    Some(numbered(rules, sys::boot_time().ok()?))
}

/// Whether this answer holds until the rules change. "There is no such chain" does; any other
/// failure may be one of the moment, and programs end with 1 for those too.
fn lasts(out: &Output) -> bool {
    let none = b"No chain/target/match by that name";
    let none = out.stderr.windows(none.len()).any(|w| w == none);
    out.stdout.len() <= LONGEST && (out.status.success() || none)
}

/// `run`, unless it has answered since the rules last changed. `run` says with `false` that its
/// answer is one for this moment only.
fn remembered(
    said: &Mutex<Said>,
    key: String,
    generation: Option<Generation>,
    run: impl FnOnce() -> (Option<String>, bool),
) -> Option<String> {
    let lock = || said.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((then, answer)) = lock().get(&key) {
        if generation == Some(*then) {
            return answer.clone();
        }
    }
    let (answer, lasting) = run();
    match generation.filter(|_| lasting) {
        Some(now) => lock().insert(key, (now, answer.clone())),
        None => lock().remove(&key),
    };
    answer
}

/// What a command that only lists rules prints, if it ran and was content.
pub(crate) fn listing(pass: &mut Pass, program: &str, args: &[&str]) -> Option<String> {
    static SAID: Mutex<Said> = Mutex::new(BTreeMap::new());
    let key = format!("{program} {}", args.join(" "));
    // Read before the program runs: a change beside it is seen the next time.
    remembered(&SAID, key, generation(), || {
        match sys::run(pass, program, args, &[]) {
            Ok(out) => {
                let good = out.status.success();
                let text = good.then(|| String::from_utf8_lossy(&out.stdout).into_owned());
                (text, lasts(&out))
            }
            Err(_) => (None, false),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_asked_again_only_after_the_rules_have_changed() {
        let said = Mutex::new(Said::new());
        let mut calls = 0;
        let mut ask = |generation, lasting| {
            remembered(&said, "nft".to_owned(), generation, || {
                calls += 1;
                (Some(calls.to_string()), lasting)
            })
        };
        let at = |rules, seconds| Some(numbered(rules, Duration::from_secs(seconds)));
        let answers = [
            ask(at(7, 0), true),
            ask(at(7, 599), true),
            ask(at(8, 599), true),
            // Nobody counts the changes: asked each time, and nothing of before is left.
            ask(None, true),
            ask(at(8, 599), true),
            // A failure of the moment is not held.
            ask(at(9, 599), false),
            ask(at(9, 599), true),
            ask(at(9, 599), true),
            // Nor is anything for good.
            ask(at(9, 600), true),
        ];
        let asked = [1, 1, 2, 3, 4, 5, 6, 6, 7].map(|n| Some(n.to_string()));
        assert_eq!(answers, asked);
    }

    #[test]
    fn only_an_answer_about_the_rules_is_held() {
        use std::os::unix::process::ExitStatusExt;
        let said = |code: i32, stdout: &str, stderr: &str| {
            lasts(&Output {
                status: std::process::ExitStatus::from_raw(code << 8),
                stdout: stdout.into(),
                stderr: stderr.into(),
            })
        };
        assert!(said(0, "-N DOCKER-USER", ""));
        assert!(said(
            1,
            "",
            "iptables: No chain/target/match by that name.\n"
        ));
        assert!(!said(1, "", "netlink: Error: cache initialization failed"));
        assert!(!said(
            4,
            "",
            "Another app is currently holding the xtables lock"
        ));
        assert!(!said(0, &"x".repeat(LONGEST + 1), ""));
    }
}

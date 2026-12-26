//! One connection to the keeper's socket, the arguments of a verb, and what a write says.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(feature = "tls")]
use std::process::Command;
use std::time::{Duration, Instant};

use wgrest_core::code::{Code, Value, Values};
use wgrest_core::model::Secret;
use wgrest_core::wire::{Answer, Do, Document, Message, Reply, StateDoc, Written, MAX_LINE};

use wgrest_host::sys;

use super::words;

/// Why a verb did not do its work.
#[derive(Debug)]
pub enum Fail {
    /// The arguments are wrong; the text says how they go.
    Usage(&'static str),
    /// One sentence.
    Said(String),
}

impl From<Code> for Fail {
    fn from(code: Code) -> Self {
        Self::Said(words::sentence(code, &Values::new()))
    }
}

impl From<std::io::Error> for Fail {
    fn from(error: std::io::Error) -> Self {
        Self::Said(format!("That did not work: {error}."))
    }
}

pub type Done = Result<(), Fail>;

/// The options that take a value; every other one is a switch.
const VALUED: &[&str] = &[
    "--person",
    "--note",
    "--network",
    "--public-key",
    "--exit",
    "--ends",
    "--title",
    "--port",
    "--range",
    "--mtu",
    "--engine",
    "--out",
    "--admin",
    "--from",
    "--apply",
];

/// The words after the verb.
pub struct Args {
    pub words: Vec<String>,
    options: BTreeMap<String, String>,
}

impl Args {
    /// Takes only the options in `allowed`.
    pub fn parse(rest: &[String], allowed: &[&str], usage: &'static str) -> Result<Self, Fail> {
        let mut args = Self {
            words: Vec::new(),
            options: BTreeMap::new(),
        };
        let mut rest = rest.iter();
        while let Some(word) = rest.next() {
            if !word.starts_with("--") {
                args.words.push(word.clone());
                continue;
            }
            if !allowed.contains(&word.as_str()) {
                return Err(Fail::Usage(usage));
            }
            let value = if VALUED.contains(&word.as_str()) {
                rest.next().ok_or(Fail::Usage(usage))?.clone()
            } else {
                String::new()
            };
            args.options.insert(word.clone(), value);
        }
        Ok(args)
    }

    pub fn has(&self, option: &str) -> bool {
        self.options.contains_key(option)
    }

    pub fn get(&self, option: &str) -> Option<&str> {
        self.options.get(option).map(String::as_str)
    }

    /// An option read by its type's own rule.
    pub fn read<T: std::str::FromStr<Err = Code>>(&self, option: &str) -> Result<Option<T>, Fail> {
        Ok(self.get(option).map(str::parse).transpose()?)
    }

    /// A number; `code` is what a wrong one is called.
    pub fn number<T: std::str::FromStr>(
        &self,
        option: &str,
        code: Code,
    ) -> Result<Option<T>, Fail> {
        self.get(option)
            .map(|text| text.parse().map_err(|_| Fail::from(code)))
            .transpose()
    }
}

/// Waits until something listens at `socket`, as right after a start; false if nothing comes.
pub fn listens(socket: &Path, within: Duration) -> bool {
    let end = Instant::now() + within;
    loop {
        match UnixStream::connect(socket) {
            Ok(_) => return true,
            Err(_) if Instant::now() >= end => return false,
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Runs `program` in the unit `unit` of its own, which a login that drops does not stop, waits for
/// it and says what it said into `log`. Whether it ended well.
#[cfg(feature = "tls")]
pub fn in_unit(
    shell: &mut Shell,
    unit: &str,
    log: &str,
    program: &Path,
    args: &[&str],
) -> Result<bool, Fail> {
    // What an earlier one said is not this one's.
    let _ = std::fs::remove_file(log);
    let status = Command::new("systemd-run")
        // A oneshot is waited for without the message bus, which `--wait` needs.
        .arg(format!("--unit={unit}"))
        .args(["--collect", "--quiet", "--property=Type=oneshot"])
        // systemd itself writes a log anew only from version 248 on.
        .args(["/bin/sh", "-c"])
        .arg(format!("exec \"$0\" \"$@\" >{log}"))
        .arg(program)
        .args(args)
        .status()?;
    shell.say(std::fs::read_to_string(log).unwrap_or_default().trim_end())?;
    Ok(status.success())
}

/// The verbs' way to the keeper, and to the person.
pub struct Shell<'a> {
    socket: &'a Path,
    open: Option<BufReader<UnixStream>>,
    sent: u64,
    /// How long one answer may take.
    wait: Duration,
    pub input: &'a mut dyn BufRead,
    pub out: &'a mut dyn Write,
}

impl<'a> Shell<'a> {
    pub fn new(socket: &'a Path, input: &'a mut dyn BufRead, out: &'a mut dyn Write) -> Self {
        Self {
            socket,
            open: None,
            sent: 0,
            // A download or a check may take a while; a dead keeper must not take for ever.
            wait: Duration::from_secs(120),
            input,
            out,
        }
    }

    pub fn say(&mut self, text: impl std::fmt::Display) -> Done {
        Ok(writeln!(self.out, "{text}")?)
    }

    /// One line that the person types, without its end.
    pub fn line(&mut self) -> Result<String, Fail> {
        let mut line = String::new();
        self.input.read_line(&mut line)?;
        Ok(line.trim_end_matches(['\n', '\r']).to_owned())
    }

    /// A line that the terminal does not show as it is typed.
    pub fn secret(&mut self) -> Result<Secret, Fail> {
        let _hidden = sys::hide_typing(0);
        Ok(Secret::new(self.line()?))
    }

    /// Waits until the keeper is there, if it comes at all.
    pub fn wait_for_keeper(&self, within: Duration) {
        listens(self.socket, within);
    }

    /// Gives the next answers this long, over a new connection.
    #[cfg(feature = "tls")]
    pub fn within(&mut self, wait: Duration) {
        (self.wait, self.open) = (wait, None);
    }

    /// Sends one ask and returns its answer; a refusal is its sentence.
    pub fn ask(&mut self, act: Do) -> Result<Answer, Fail> {
        let away = |_| Fail::from(Code::KeeperAway);
        let stream = match &mut self.open {
            Some(stream) => stream,
            empty => {
                let stream = UnixStream::connect(self.socket).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        Fail::Said("Run this as root.".to_owned())
                    } else {
                        away(e)
                    }
                })?;
                stream.set_read_timeout(Some(self.wait)).map_err(away)?;
                empty.insert(BufReader::new(stream))
            }
        };
        let of_state = matches!(act, Do::Read(wgrest_core::wire::Read::State));
        self.sent += 1;
        let message = Message {
            id: self.sent,
            via: None,
            auth: None,
            act,
        };
        let mut line = serde_json::to_vec(&message).map_err(|_| Code::BadRequest)?;
        line.push(b'\n');
        stream.get_mut().write_all(&line).map_err(away)?;
        loop {
            let mut line = Vec::new();
            stream
                .by_ref()
                .take(MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut line)
                .map_err(away)?;
            if line.pop() != Some(b'\n') {
                return Err(Code::KeeperAway.into());
            }
            let reply = Reply::read(&line).map_err(|_| Code::KeeperAway)?;
            if reply.id != self.sent {
                continue;
            }
            return match reply.reply {
                Answer::Error(mut problem) => {
                    // The commands of these sentences are other ones from the host of a container.
                    if !of_state
                        && matches!(problem.code, Code::AddressNeeded | Code::NoNetwork)
                        && self.state().is_ok_and(|s| s.server.container)
                    {
                        problem
                            .values
                            .insert("container".to_owned(), Value::Number(1));
                    }
                    Err(Fail::Said(words::sentence(problem.code, &problem.values)))
                }
                answer => Ok(answer),
            };
        }
    }

    pub fn doc(&mut self, what: wgrest_core::wire::Read) -> Result<Document, Fail> {
        match self.ask(Do::Read(what))? {
            Answer::Doc(doc) => Ok(doc),
            _ => Err(Code::KeeperAway.into()),
        }
    }

    pub fn state(&mut self) -> Result<Box<StateDoc>, Fail> {
        match self.doc(wgrest_core::wire::Read::State)? {
            Document::State(state) => Ok(state),
            _ => Err(Code::KeeperAway.into()),
        }
    }

    pub fn live(&mut self) -> Result<Box<wgrest_core::wire::Live>, Fail> {
        match self.doc(wgrest_core::wire::Read::Live)? {
            Document::Live(live) => Ok(live),
            _ => Err(Code::KeeperAway.into()),
        }
    }

    /// Asks for a write and says what the keeper adds to it.
    pub fn write(&mut self, act: Do) -> Result<Box<Written>, Fail> {
        let Answer::Written(written) = self.ask(act)? else {
            return Err(Code::KeeperAway.into());
        };
        for fault in &written.faults {
            self.say(words::sentence(fault.code, &fault.values))?;
        }
        if let Some(confirm) = written.confirm {
            let container = self.state().is_ok_and(|s| s.server.container);
            self.say(format_args!(
                "Not saved yet. Run `{}` before {}, or the old settings come back.",
                words::command(container, "confirm"),
                words::time(confirm.until)
            ))?;
        }
        Ok(written)
    }
}

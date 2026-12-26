//! The WireGuard-style grammar, line by line: finding the blocks, and changing single lines.

use super::doc::{Block, Doc, Field, Kind, Setting};

/// The WireGuard grammar.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Ini {
    /// Each with its own line end, so that an untouched line is written back as it was.
    lines: Vec<String>,
    /// Where the headers are, which `set` keeps: with 10,000 devices to look for them again at
    /// each setting takes a minute.
    headers: Vec<usize>,
    crlf: bool,
}

/// Where a block lies, as indexes of lines.
struct Span {
    /// The first of the comment lines above the header that belong to it.
    lead: usize,
    header: usize,
    /// Behind its last line.
    end: usize,
}

/// What stands before each line of an off block: our mark, or that of `pivpn -off`, which also
/// marks the comments around the block.
const OFF: [&str; 2] = ["#~", "#[disabled]"];

fn after_mark(line: &str) -> Option<&str> {
    OFF.iter().find_map(|mark| line.strip_prefix(mark))
}

/// The mark of a line of an off block, as it is written before another one; empty if it has none.
pub(crate) fn mark(line: &str) -> &'static str {
    match OFF
        .iter()
        .position(|mark| line.trim_start().starts_with(mark))
    {
        Some(0) => "#~ ",
        Some(_) => "#[disabled] ",
        None => "",
    }
}

/// Whether a line is one of an off block, and what stands behind the mark.
fn unmark(line: &str) -> (bool, &str) {
    let trimmed = line.trim();
    after_mark(trimmed).map_or((false, trimmed), |rest| (true, rest.trim()))
}

/// The part of a line that WireGuard reads.
fn code(body: &str) -> &str {
    body.split('#').next().unwrap_or_default().trim()
}

/// A key as it is compared: `wg` drops every space of its own lines before it reads them.
fn lower(ours: bool, key: &str) -> String {
    let all = key.chars().filter(|c| ours || !c.is_whitespace());
    all.collect::<String>().to_ascii_lowercase()
}

fn pair(text: &str) -> Option<(&str, &str)> {
    let (key, value) = text.split_once('=')?;
    Some((key.trim(), value.trim()))
}

/// The key of a line, ours or WireGuard's, and whether it is ours.
fn key_of(body: &str) -> Option<(bool, &str)> {
    match body.strip_prefix('#') {
        Some(comment) => pair(comment).map(|(k, _)| (true, k)),
        None => pair(code(body)).map(|(k, _)| (false, k)),
    }
}

fn is_header(line: &str) -> bool {
    code(unmark(line).1).starts_with('[')
}

fn kind(header: &str) -> Kind {
    match lower(false, code(header)).as_str() {
        "[interface]" => Kind::Interface,
        "[peer]" => Kind::Peer,
        "[server]" => Kind::Server,
        "[admin]" => Kind::Admin,
        "[token]" => Kind::Token,
        "[forestvpn]" => Kind::ForestVpn,
        "[host]" => Kind::Host,
        _ => Kind::Other,
    }
}

/// A comment that can stand above a header and belong to it.
fn leads(line: &str) -> bool {
    let body = unmark(line).1;
    body.starts_with('#') && !line.trim().starts_with("#~") && !body.starts_with("### end")
}

/// Our keys in a file that other programs share: `[Interface]` and `[Peer]`.
const OURS: [&str; 18] = [
    "title",
    "engine",
    "lan",
    "stopped",
    "adopted",
    "whendown",
    "id",
    "name",
    "person",
    "note",
    "access",
    "dns",
    "exit",
    "ends",
    "state",
    "since",
    "setup",
    "oldaddress",
];

/// A header that a person commented out: what follows is no longer the block's above it.
pub(crate) fn retired(line: &str) -> bool {
    let text = line.trim().trim_start_matches('#').trim_start();
    line.trim().starts_with('#') && text.starts_with('[') && text.ends_with(']')
}

/// The name that wg-easy (`# Client: name (id)`) or pivpn (`### begin name ###`) wrote.
fn program_name(line: &str) -> Option<&str> {
    let line = unmark(line).1;
    if let Some(rest) = line.strip_prefix("# Client:") {
        return Some(rest.rsplit_once('(').map_or(rest, |(name, _)| name).trim());
    }
    let rest = line.strip_prefix("### begin ")?;
    Some(rest.trim_end_matches('#').trim())
}

/// A comment that is only words, not a setting that was commented out.
fn words(line: &str) -> Option<&str> {
    let text = line.trim().strip_prefix('#')?;
    let text = text.trim_start_matches('#').trim();
    let plain = !text.is_empty() && !text.contains('=') && !text.starts_with(['~', '[']);
    plain.then_some(text)
}

impl Ini {
    pub fn new(text: &str) -> Self {
        let mut ini = Self {
            lines: text.split_inclusive('\n').map(str::to_owned).collect(),
            headers: Vec::new(),
            crlf: text.contains("\r\n"),
        };
        ini.find_headers();
        ini
    }

    fn find_headers(&mut self) {
        let lines = self.lines.iter().enumerate();
        let headers = lines.filter(|(_, line)| is_header(line));
        self.headers = headers.map(|(at, _)| at).collect();
    }

    fn line(&self, at: usize) -> &str {
        self.lines.get(at).map_or("", String::as_str)
    }

    fn eol(&self) -> &'static str {
        if self.crlf {
            "\r\n"
        } else {
            "\n"
        }
    }

    fn lead(&self, header: usize) -> usize {
        let mut start = header;
        while start > 0 && leads(self.line(start - 1)) {
            start -= 1;
        }
        let apart = start == 0 || {
            let above = self.line(start - 1).trim();
            above.is_empty() || unmark(above).1.starts_with("### end")
        };
        if apart {
            return start;
        }
        // Stuck to the block above: only what names a device is taken from it.
        if start + 1 == header && words(self.line(start)).is_some() {
            return start;
        }
        let mut own = header;
        while own > start && program_name(self.line(own - 1)).is_some() {
            own -= 1;
        }
        own
    }

    fn span(&self, at: usize) -> Option<Span> {
        let header = *self.headers.get(at)?;
        let next = self.headers.get(at + 1).map(|&next| self.lead(next));
        Some(Span {
            lead: self.lead(header),
            header,
            end: self.end(header, next.unwrap_or(self.lines.len())),
        })
    }

    /// Behind the last line of a block: its last setting and what is stuck to that. A comment
    /// further down is a person's, also if there is a `=` in it.
    fn end(&self, header: usize, limit: usize) -> usize {
        let (off, head) = unmark(self.line(header));
        let shared = matches!(kind(head), Kind::Interface | Kind::Peer);
        let key = |i: usize| {
            let (marked, body) = unmark(self.line(i));
            key_of(body).filter(|_| marked == off)
        };
        let cut = |from: usize| {
            let mut below = from..limit;
            below.find(|&i| retired(self.line(i))).unwrap_or(limit)
        };
        // Other programs still read a setting below such a header; ours are all comments.
        let mut rows = (header + 1..if shared { limit } else { cut(header + 1) }).rev();
        let last = if off {
            rows.find(|&i| unmark(self.line(i)).0)
        } else {
            rows.find(|&i| key(i).is_some_and(|(ours, _)| !(ours && shared)))
        };
        let mut last = last.unwrap_or(header);
        let limit = cut(last + 1);
        let ours = |&i: &usize| {
            key(i).is_some_and(|(ours, k)| ours && OURS.iter().any(|o| o.eq_ignore_ascii_case(k)))
        };
        last = (last + 1..limit).rev().find(ours).unwrap_or(last);
        (last + 1..limit)
            .find(|&i| self.line(i).trim().is_empty())
            .unwrap_or(limit)
    }

    fn block(&self, at: usize, span: &Span) -> Block {
        let (off, head) = unmark(self.line(span.header));
        let mut block = Block {
            kind: kind(head),
            off,
            line: number(span.header),
            at,
            net: String::new(),
            set: Vec::new(),
            ours: Vec::new(),
            note: None,
        };
        for i in span.header + 1..span.end {
            let (marked, body) = unmark(self.line(i));
            if marked != off {
                continue;
            }
            let (list, text, ours) = match body.strip_prefix('#') {
                Some(comment) => (&mut block.ours, comment, true),
                None => (&mut block.set, code(body), false),
            };
            list.extend(pair(text).map(|(key, value)| Setting {
                key: lower(ours, key),
                value: value.to_owned(),
                line: number(i),
            }));
        }
        block.note = self.note(span).map(str::to_owned);
        block
    }

    /// What the comments around a header call the block.
    fn note(&self, span: &Span) -> Option<&str> {
        let lead = || (span.lead..span.header).map(|i| self.line(i));
        let named = lead().find_map(|l| pair(l.trim().strip_prefix('#')?));
        if let Some((key, name)) = named {
            if key.eq_ignore_ascii_case("name") {
                return Some(name);
            }
        }
        if let Some(name) = lead().find_map(program_name) {
            return Some(name);
        }
        if span.header == span.lead + 1 {
            if let Some(name) = words(self.line(span.lead)) {
                return Some(name);
            }
        }
        self.below(span)
    }

    /// The single comment line below a header, which names the block.
    fn below(&self, span: &Span) -> Option<&str> {
        let off = unmark(self.line(span.header)).0;
        let said = |i| {
            let (marked, body) = unmark(self.line(i));
            words(body).filter(|_| i < span.end && marked == off)
        };
        said(span.header + 1).filter(|_| said(span.header + 2).is_none())
    }

    /// The first setting below an off block that is not marked: for every other program it
    /// belongs to the block above, so nobody could say whose it is. The same for a line with a
    /// NUL, which `wg-quick` reads as if it were not there.
    pub fn stray(&self) -> Option<u32> {
        let mut hidden = false;
        let found = self.lines.iter().position(|line| {
            let (marked, body) = unmark(line);
            if is_header(line) {
                hidden = marked;
            }
            line.contains('\0') || hidden && !marked && matches!(key_of(body), Some((false, _)))
        });
        found.map(number)
    }

    /// Writes `body` as a line of its own behind the mark of its block, if that is off.
    fn new_line(&self, mark: &str, body: &str) -> String {
        format!("{mark}{body}{}", self.eol())
    }

    /// Ends the last line, if it has no end yet.
    fn close(&mut self) {
        let eol = self.eol();
        if let Some(last) = self.lines.last_mut().filter(|l| !l.ends_with('\n')) {
            last.push_str(eol);
        }
    }

    fn insert(&mut self, at: usize, line: String) {
        if at >= self.lines.len() {
            self.close();
        }
        let at = at.min(self.lines.len());
        self.lines.insert(at, line);
        for header in self.headers.iter_mut().filter(|h| **h >= at) {
            *header += 1;
        }
    }
}

fn number(index: usize) -> u32 {
    u32::try_from(index + 1).unwrap_or(u32::MAX)
}

fn written(field: &Field, value: &str) -> String {
    let hash = if field.ours { "# " } else { "" };
    format!("{hash}{} = {value}", field.key)
}

impl std::fmt::Display for Ini {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.lines.iter().try_for_each(|line| f.write_str(line))
    }
}

impl Doc for Ini {
    fn blocks(&self) -> Vec<Block> {
        let all = (0..self.headers.len()).filter_map(|at| Some((at, self.span(at)?)));
        all.map(|(at, span)| self.block(at, &span)).collect()
    }

    fn set(&mut self, at: usize, field: &Field) {
        let Some(span) = self.span(at) else {
            return;
        };
        // The one the block has: `pivpn -on` takes away no other.
        let mark = mark(self.line(span.header));
        let off = !mark.is_empty();
        let found: Vec<usize> = (span.header + 1..span.end)
            .filter(|&i| {
                let (marked, body) = unmark(self.line(i));
                marked == off
                    && key_of(body).is_some_and(|(ours, key)| {
                        ours == field.ours && lower(ours, key) == lower(ours, field.key)
                    })
            })
            .collect();
        let mut extra = found.clone();
        if let Some(value) = &field.value {
            let body = written(field, value);
            match found.first() {
                Some(&first) => {
                    extra.remove(0);
                    let old = self.line(first);
                    let indent = &old[..old.len() - old.trim_start().len()];
                    let end = &old[old.trim_end().len()..];
                    let comment = (!field.ours)
                        .then(|| unmark(old).1.split_once('#'))
                        .flatten()
                        .map_or_else(String::new, |(_, c)| format!(" #{c}"));
                    let line = format!("{indent}{mark}{body}{comment}{end}");
                    if let Some(slot) = self.lines.get_mut(first) {
                        *slot = line;
                    }
                }
                None => {
                    // Ours stand together below the header and its name; WireGuard's own after
                    // the last.
                    let last = (span.header + 1..span.end).rev().find(|&i| {
                        let (marked, body) = unmark(self.line(i));
                        marked == off && key_of(body).is_some_and(|(ours, _)| ours || !field.ours)
                    });
                    let head = span.header + usize::from(self.below(&span).is_some());
                    let line = self.new_line(mark, &body);
                    self.insert(last.unwrap_or(head) + 1, line);
                }
            }
        }
        for i in extra.into_iter().rev() {
            self.lines.remove(i);
            for header in self.headers.iter_mut().filter(|h| **h > i) {
                *header -= 1;
            }
        }
    }

    fn switch(&mut self, at: usize, off: bool) {
        let Some(span) = self.span(at) else {
            return;
        };
        let from = if off { span.header } else { span.lead };
        for line in self.lines.iter_mut().take(span.end).skip(from) {
            if off && !line.trim().is_empty() {
                line.insert_str(0, "#~ ");
            } else if !off {
                if let Some(rest) = after_mark(line.trim_start()) {
                    *line = rest.strip_prefix(' ').unwrap_or(rest).to_owned();
                }
            }
        }
        // A header that was marked twice shows itself, or hides.
        let known = |at: usize| self.headers.binary_search(&at).is_ok();
        if (span.header..span.end).any(|at| is_header(self.line(at)) != known(at)) {
            self.find_headers();
        }
    }

    fn remove(&mut self, at: usize) {
        let Some(span) = self.span(at) else {
            return;
        };
        let block = self.block(at, &span);
        // A comment above goes with the block if it names it; a heading for a group stays.
        let alone = span.lead + 1 == span.header && block.own("name").is_none();
        let names = |line: &str| {
            let name = line.trim().strip_prefix('#').and_then(pair);
            program_name(line).is_some()
                || name.is_some_and(|(key, _)| key.eq_ignore_ascii_case("name"))
                || (alone && words(line).is_some())
        };
        let mut start = (span.lead..span.header)
            .find(|&i| names(self.line(i)))
            .unwrap_or(span.header);
        let mut end = span.end;
        while end < self.lines.len() && self.line(end).trim().is_empty() {
            end += 1;
        }
        if end == self.lines.len() && start > 0 && self.line(start - 1).trim().is_empty() {
            start -= 1;
        }
        self.lines.drain(start..end);
        // Kept as `set` keeps them: to look for all of them again for each of a person's
        // thousands of devices takes the square of the time.
        let gone = end - start;
        self.headers.retain(|h| !(start..end).contains(h));
        for header in self.headers.iter_mut().filter(|h| **h >= end) {
            *header -= gone;
        }
        // A heading that stays must not become the name of the device that comes after it.
        let stuck = start > 0 && leads(self.line(start - 1));
        if stuck && !self.line(start).trim().is_empty() {
            self.insert(start, self.eol().to_owned());
        }
    }

    fn append(&mut self, kind: Kind, _net: &str, _id: &str, off: bool, fields: &[Field]) {
        let header = match kind {
            Kind::Interface => "[Interface]",
            Kind::Peer => "[Peer]",
            Kind::Server => "[Server]",
            Kind::Admin => "[Admin]",
            Kind::Token => "[Token]",
            Kind::ForestVpn => "[ForestVPN]",
            Kind::Host => "[Host]",
            Kind::Other => return,
        };
        self.close();
        if !self.lines.is_empty() {
            self.lines.push(self.eol().to_owned());
        }
        let mark = if off { "#~ " } else { "" };
        let line = self.new_line(mark, header);
        self.headers.push(self.lines.len());
        self.lines.push(line);
        let ours = fields.iter().filter(|f| f.ours);
        for field in ours.chain(fields.iter().filter(|f| !f.ours)) {
            if let Some(value) = &field.value {
                let line = self.new_line(mark, &written(field, value));
                self.lines.push(line);
            }
        }
    }
}

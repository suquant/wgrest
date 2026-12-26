//! UCI export text to sections and options, each with the bytes it takes.

use std::ops::Range;

use crate::conf::read::{bad, Line};

/// One `config`, `option`, `list` or `package` with the bytes it takes, its line end included.
pub(super) struct Statement {
    pub words: Vec<String>,
    pub at: Range<usize>,
    pub line: u32,
}

/// The words of the text, as `uci` reads them: quotes may hold spaces and line ends.
fn statements(text: &str) -> Line<Vec<Statement>> {
    let mut all = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    let (mut quote, mut escaped, mut comment) = (None, false, false);
    let (mut start, mut line, mut first) = (0, 1u32, 1u32);
    for (i, c) in text.char_indices() {
        if c == '\n' {
            line += 1;
        }
        if comment && c != '\n' {
            continue;
        }
        if escaped {
            escaped = false;
            word.get_or_insert_default().push(c);
            continue;
        }
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some('"') | None, '\\') => escaped = true,
            (Some(_), _) => word.get_or_insert_default().push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, '#') => {
                words.extend(word.take());
                comment = true;
            }
            // Here `uci` starts another statement, on the same line; no export has that.
            (None, ';') => return Err(bad(line)),
            (None, '\n') => {
                words.extend(word.take());
                if !words.is_empty() {
                    all.push(Statement {
                        words: std::mem::take(&mut words),
                        at: start..i + 1,
                        line: first,
                    });
                }
                (start, first, comment) = (i + 1, line, false);
            }
            (None, c) if c.is_whitespace() => words.extend(word.take()),
            (None, _) => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() || escaped {
        return Err(bad(first));
    }
    words.extend(word.take());
    if !words.is_empty() {
        all.push(Statement {
            words,
            at: start..text.len(),
            line: first,
        });
    }
    Ok(all)
}

/// One `config` with its options.
pub(super) struct Section {
    pub kind: String,
    pub name: String,
    pub line: u32,
    /// The bytes of the `config` line.
    pub head: Range<usize>,
    pub options: Vec<Statement>,
}

impl Section {
    /// Behind the last option.
    pub fn end(&self) -> usize {
        self.options.last().map_or(self.head.end, |o| o.at.end)
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        let mut found = self.options.iter().rev();
        let option = found.find(|o| o.words.get(1).is_some_and(|w| w == name))?;
        option.words.get(2).map(String::as_str)
    }
}

pub(super) fn sections(text: &str) -> Line<Vec<Section>> {
    let mut all: Vec<Section> = Vec::new();
    for statement in statements(text)? {
        let count = statement.words.len();
        let mut words = statement.words.iter().map(String::as_str);
        match words.next() {
            Some("config") if count <= 3 => {
                let kind = words.next().ok_or(bad(statement.line))?.to_owned();
                all.push(Section {
                    kind,
                    name: words.next().unwrap_or_default().to_owned(),
                    line: statement.line,
                    head: statement.at,
                    options: Vec::new(),
                });
            }
            Some("option" | "list") if count == 3 => {
                let line = bad(statement.line);
                all.last_mut().ok_or(line)?.options.push(statement);
            }
            Some("package") if all.is_empty() => {}
            _ => return Err(bad(statement.line)),
        }
    }
    Ok(all)
}

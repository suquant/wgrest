//! What the two grammars have in common: blocks with settings, changed one at a time.

/// What a block or a section is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Interface,
    Peer,
    Server,
    Admin,
    Token,
    ForestVpn,
    Host,
    Other,
}

/// One `key = value`, with the key in lower case.
#[derive(Clone, Debug)]
pub(crate) struct Setting {
    pub key: String,
    pub value: String,
    pub line: u32,
}

/// One block and what its lines say.
#[derive(Debug)]
pub(crate) struct Block {
    pub kind: Kind,
    /// Only wgrest sees it.
    pub off: bool,
    pub line: u32,
    /// How [`Doc`] finds it again.
    pub at: usize,
    /// The network of a UCI section; empty in a WireGuard file, which holds one.
    pub net: String,
    /// WireGuard's own settings.
    pub set: Vec<Setting>,
    /// Ours.
    pub ours: Vec<Setting>,
    /// What a person or another program called it in a comment.
    pub note: Option<String>,
}

impl Block {
    pub fn own(&self, key: &str) -> Option<&Setting> {
        self.ours.iter().find(|s| s.key == key)
    }

    pub fn wg<'a>(&'a self, key: &'a str) -> impl DoubleEndedIterator<Item = &'a Setting> + 'a {
        self.set.iter().filter(move |s| s.key == key)
    }

    /// Of a setting that stands twice, `wg` takes the last.
    pub fn one<'a>(&'a self, key: &'a str) -> Option<&'a Setting> {
        self.wg(key).next_back()
    }
}

/// One setting that a block should have; no value means no line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Field {
    pub ours: bool,
    /// As a WireGuard file spells it.
    pub key: &'static str,
    pub value: Option<String>,
}

/// A file that can be changed in single settings. `at` comes from [`Doc::blocks`]; `set` and
/// `switch` keep it, `remove` and `append` do not.
pub(crate) trait Doc: std::fmt::Display {
    fn blocks(&self) -> Vec<Block>;
    fn set(&mut self, at: usize, field: &Field);
    /// Hides a block from every other program, or shows it again.
    fn switch(&mut self, at: usize, off: bool);
    fn remove(&mut self, at: usize);
    fn append(&mut self, kind: Kind, net: &str, id: &str, off: bool, fields: &[Field]);
}

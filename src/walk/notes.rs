//! What there is to tell of a walk besides its files. Threads take it down as
//! they come by it, and it is told in walk order once they are done.

use super::diag::{Code, Diagnostic};
use super::tree::{DirId, Name, Subvolume, Tree};
use super::{Errno, InodeKey};

/// Something the walk came by.
pub enum Event<'a> {
    /// The walk entered a subvolume: each once.
    Subvolume(&'a Subvolume),
    /// Entries skipped for their type alone, as expected of any tree.
    Skipped(Skipped<'a>),
    Diagnostic(Diagnostic),
}

/// An entry of a type the walk never opens. There can be millions, so its
/// path is only made on demand, and all of one type can come as one
/// ([`super::Walk::counting_skipped`]).
pub struct Skipped<'a> {
    pub code: Code,
    /// The entries this stands for: if several, it is any of them.
    pub count: u64,
    tree: &'a Tree,
    dir: DirId,
    name: &'a [u8],
}

impl Skipped<'_> {
    pub fn diagnostic(&self) -> Diagnostic {
        Diagnostic {
            code: self.code,
            path: self.tree.path_in(self.dir, self.name),
            errno: None,
            owner: None,
        }
    }
}

/// Where in a walk something was: at which entry of a directory, or once that
/// was listed ([`At::end`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct At {
    pub dir: DirId,
    pub entry: u32,
}

impl At {
    pub fn end(dir: DirId) -> At {
        At {
            dir,
            entry: u32::MAX,
        }
    }
}

/// A [`Diagnostic`] in the making.
pub(super) struct Problem {
    pub at: At,
    pub code: Code,
    /// The entry's; empty for the directory itself.
    pub name: Vec<u8>,
    pub errno: Option<Errno>,
    pub owner: Option<u32>,
    /// The file it is about: told once, however many names that has.
    pub file: Option<InodeKey>,
}

/// An entry skipped, with its name in [`Notes::skipped_names`], or one of
/// `count`.
pub(super) struct Skip {
    pub at: At,
    pub name: Name,
    pub code: Code,
    pub count: u64,
}

#[derive(Default)]
pub(super) struct Notes {
    /// From before the walk.
    pub first: Vec<Diagnostic>,
    pub problems: Vec<Problem>,
    pub skipped: Vec<Skip>,
    pub skipped_names: Vec<u8>,
    /// Per subvolume of the tree, its first directory.
    pub entered: Vec<DirId>,
}

impl Notes {
    /// Tells all in walk order, each subvolume before what is in it, until
    /// `tell` returns `true`.
    pub fn tell(mut self, tree: &Tree, mut tell: impl FnMut(Event<'_>) -> bool) {
        if (self.first.into_iter()).any(|d| tell(Event::Diagnostic(d))) {
            return;
        }
        self.problems.sort_by_key(|p| p.at);
        self.skipped.sort_unstable_by_key(|s| s.at);
        let mut told = std::collections::HashSet::new();
        let mut subvolumes = self.entered.iter().zip(tree.subvolumes()).peekable();
        let mut problems = self.problems.into_iter().peekable();
        let mut skipped = self.skipped.into_iter().peekable();
        loop {
            let next = |at: Option<At>| at.unwrap_or(At::end(DirId(u32::MAX)));
            let problem = next(problems.peek().map(|p| p.at));
            let skip = next(skipped.peek().map(|s| s.at));
            let stop = if let Some((_, subvolume)) =
                subvolumes.next_if(|(dir, _)| **dir <= problem.min(skip).dir)
            {
                tell(Event::Subvolume(subvolume))
            } else if let Some(s) = skipped.next_if(|s| s.at < problem) {
                tell(Event::Skipped(Skipped {
                    code: s.code,
                    count: s.count,
                    tree,
                    dir: s.at.dir,
                    name: s.name.of(&self.skipped_names),
                }))
            } else if let Some(p) = problems.next() {
                p.file.is_none_or(|file| told.insert(file))
                    && tell(Event::Diagnostic(Diagnostic {
                        code: p.code,
                        path: tree.path_in(p.at.dir, &p.name),
                        errno: p.errno,
                        owner: p.owner,
                    }))
            } else {
                true
            };
            if stop {
                return;
            }
        }
    }
}

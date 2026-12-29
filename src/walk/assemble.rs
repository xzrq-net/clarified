//! Puts what the threads of a walk took down in walk order ([`Place`]). That
//! depends on the tree alone: which thread came by what, and when, leaves no
//! trace.

use std::sync::Arc;

use super::classify::Rules;
use super::diag::Diagnostic;
use super::listing::{Files, Listing};
use super::notes::{At, Notes, Problem};
use super::scope::Scope;
use super::tree::{DirId, DirNode, Subvolume, Tree};
use super::worker::{DirRecord, Output, Subvol};
use super::{Code, Place};

pub(super) struct Walked {
    pub outputs: Vec<Output>,
    /// By [`Subvol::index`].
    pub subvolumes: Vec<Arc<Subvol>>,
    /// The walk went through everything.
    pub complete: bool,
}

pub(super) fn assemble(
    scope: Scope,
    rules: Arc<Rules>,
    first: Vec<Diagnostic>,
    walked: Walked,
) -> Listing {
    let Walked {
        mut outputs,
        subvolumes,
        complete,
    } = walked;
    let order = Order::of(outputs.iter().flat_map(|o| &o.dirs));

    // The first directory of each subvolume says where it was entered.
    let mut entered: Vec<Option<DirId>> = vec![None; subvolumes.len()];
    for dir in outputs.iter().flat_map(|o| &o.dirs) {
        let (id, first) = (order.place(dir.id), &mut entered[dir.subvol as usize]);
        *first = Some(first.map_or(id, |first| first.min(id)));
    }
    let mut by_entry: Vec<(DirId, usize)> = (entered.iter().enumerate())
        // One of a directory that there was no room for has none.
        .filter_map(|(i, first)| Some(((*first)?, i)))
        .collect();
    by_entry.sort_unstable();
    let mut subvol = vec![u32::MAX; subvolumes.len()];
    for (to, &(_, from)) in (0..).zip(&by_entry) {
        subvol[from] = to;
    }
    let subvol = |index: u32| subvol[index as usize];

    // The one with the most files first, so that the others are added to it.
    outputs.sort_by_key(|o| std::cmp::Reverse(o.files.len()));
    let total = outputs.iter().map(|o| o.files.len()).sum::<usize>();
    // The names in each directory are with the thread that listed it: where they
    // are among all.
    let mut names_of = vec![0; order.0.len()];
    let mut base = 0;
    for output in &outputs {
        for dir in &output.dirs {
            names_of[dir.id.0 as usize] = base;
        }
        base += output.names.len();
    }
    let mut names = Vec::new();
    names.reserve_exact(base);
    let mut dirs: Vec<Option<DirNode>> = Vec::new();
    dirs.resize_with(order.0.len(), || None);
    let mut notes = Notes {
        first,
        ..Notes::default()
    };
    let mut files = None;
    let mut excluded = Vec::new();
    for &(dir, i) in &by_entry {
        let readonly = subvolumes[i].readonly.get();
        if let Some(Err(errno)) = readonly {
            // Before anything else in it, as the sort is stable.
            notes.problems.push(Problem {
                at: At { dir, entry: 0 },
                code: Code::Error,
                name: Vec::new(),
                errno: Some(*errno),
                owner: None,
                file: None,
            });
        }
    }
    for output in outputs {
        let Output {
            names: own_names,
            dirs: own_dirs,
            files: mut own_files,
            problems,
            skipped,
            skipped_names,
            excluded: own_excluded,
        } = output;
        names.extend_from_slice(&own_names);
        drop(own_names);
        for dir in own_dirs {
            dirs[order.place(dir.id).0 as usize] = Some(DirNode {
                parent: dir.parent.map(|parent| order.place(parent)),
                root: dir.root,
                subvol: subvol(dir.subvol),
                name: (dir.name).after(dir.parent.map_or(0, |p| names_of[p.0 as usize])),
                ino: dir.ino,
            });
        }
        let place = |place: &mut Place| {
            place.name = place.name.after(names_of[place.dir.0 as usize]);
            place.dir = order.place(place.dir);
        };
        match &mut own_files {
            Files::Links(links) => links.iter_mut().for_each(|link| {
                let mut at = link.place();
                place(&mut at);
                (link.dir, link.name) = (at.dir, at.name);
                link.subvol = subvol(link.subvol);
            }),
            Files::Found(found) => found.iter_mut().for_each(|f| place(&mut f.place)),
        }
        match &mut files {
            None => {
                own_files.reserve_exact(total - own_files.len());
                files = Some(own_files);
            }
            Some(files) => files.append(own_files),
        }
        let at = |at: At| At {
            dir: order.place(at.dir),
            ..at
        };
        notes
            .problems
            .extend(problems.into_iter().map(|p| Problem { at: at(p.at), ..p }));
        let base = notes.skipped_names.len();
        notes.skipped_names.extend_from_slice(&skipped_names);
        notes.skipped.extend(skipped.into_iter().map(|mut s| {
            s.at = at(s.at);
            s.name = s.name.after(base);
            s
        }));
        excluded.extend(own_excluded);
    }
    let dirs = dirs
        .into_iter()
        .map(|dir| dir.expect("ids are given to directories taken down"));
    let mut tree = Tree::new(scope, rules, dirs.collect(), names);
    for &(dir, i) in &by_entry {
        let subvolume = &subvolumes[i];
        let readonly = subvolume.readonly.get().expect("asked as it was entered");
        tree.push_subvolume(Subvolume {
            id: subvolume.id,
            path: tree.path_in(dir, b""),
            readonly: readonly.as_ref().ok().copied(),
            readonly_mount: tree.root(dir).readonly_mount(),
        });
        notes.entered.push(dir);
    }
    for key in excluded {
        tree.scope_mut().reached(key);
    }
    Listing {
        tree,
        files: files.expect("a walk has a thread"),
        notes,
        complete,
    }
}

/// The place in walk order of each directory, by the id it was taken down
/// under.
struct Order(Vec<DirId>);

impl Order {
    /// Each directory comes before those in it, and those of one directory, each
    /// with all that is in it, in the order it lists them.
    fn of<'a>(dirs: impl Iterator<Item = &'a DirRecord>) -> Order {
        // By parent, roots first, and the last one listed first.
        let mut dirs: Vec<(Option<DirId>, u32, DirId)> =
            dirs.map(|dir| (dir.parent, dir.number, dir.id)).collect();
        dirs.sort_unstable_by(|a, b| (a.0, b.1, b.2).cmp(&(b.0, a.1, a.2)));
        let mut order = vec![DirId(u32::MAX); dirs.len()];
        let roots = dirs.partition_point(|dir| dir.0.is_none());
        let mut next: Vec<DirId> = dirs[..roots].iter().map(|dir| dir.2).collect();
        // Where the directories in each begin.
        let mut within = vec![0; dirs.len() + 1];
        for &(parent, ..) in &dirs[roots..] {
            within[parent.expect("sorted after the roots").0 as usize + 1] += 1;
        }
        within[0] = roots;
        for i in 1..within.len() {
            within[i] += within[i - 1];
        }
        let mut place = 0;
        while let Some(dir) = next.pop() {
            let i = dir.0 as usize;
            order[i] = DirId(place);
            place += 1;
            next.extend(dirs[within[i]..within[i + 1]].iter().map(|dir| dir.2));
        }
        assert_eq!(place as usize, dirs.len(), "every directory is in another");
        Order(order)
    }

    fn place(&self, dir: DirId) -> DirId {
        self.0[dir.0 as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::super::tree::Name;
    use super::*;

    #[test]
    fn directories_come_before_those_in_them_in_listed_order() {
        let dir = |id, parent: Option<u32>, number| DirRecord {
            id: DirId(id),
            parent: parent.map(DirId),
            number,
            root: 0,
            subvol: 0,
            name: Name::store(&mut Vec::new(), b""),
            ino: 0,
        };
        // Under root 0: 3 (at 5) with 5 in it, 1 (at 9); under root 1: 2.
        let dirs = [
            dir(4, None, 0),
            dir(0, None, 1),
            dir(1, Some(4), 9),
            dir(2, Some(0), 0),
            dir(3, Some(4), 5),
            dir(5, Some(3), 2),
        ];
        for turned in 0..dirs.len() {
            let order = Order::of(dirs[turned..].iter().chain(&dirs[..turned]));
            assert_eq!(
                order.0.iter().map(|d| d.0).collect::<Vec<_>>(),
                [4, 3, 5, 1, 0, 2]
            );
        }
        assert!(Order::of(std::iter::empty()).0.is_empty());
    }
}

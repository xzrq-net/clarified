//! Which parts of a model can bear on each other. Rounds go on only where the
//! last one changed something.

use super::model::Model;
use super::state::FileState;

/// The files by component: joined by the runs they are members of and the
/// allocations they reference. A remap goes from one member of a run to what
/// another references, so it never joins two components.
pub(super) struct Components {
    of_file: Vec<usize>,
}

impl Components {
    pub fn new(model: &Model, files: &[FileState], allocs: usize) -> Components {
        // A union-find, always halving paths. Files first, then allocations.
        let mut parent: Vec<usize> = (0..files.len() + allocs).collect();
        fn root(parent: &mut [usize], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }
        let mut join = |a: usize, b: usize| {
            let (a, b) = (root(&mut parent, a), root(&mut parent, b));
            parent[a.max(b)] = a.min(b);
        };
        for (f, file) in files.iter().enumerate() {
            for seg in &file.segs {
                join(f, files.len() + seg.alloc);
            }
        }
        for run in &model.equal {
            // A malformed run is dropped, whatever it joins.
            let mut members = (run.members.iter().map(|m| m.file.0)).filter(|&f| f < files.len());
            if let Some(first) = members.next() {
                members.for_each(|f| join(first, f));
            }
        }
        Components {
            of_file: (0..files.len()).map(|f| root(&mut parent, f)).collect(),
        }
    }

    /// Per file, whether its component has one of `files`.
    pub fn with(&self, files: impl Iterator<Item = usize>) -> Vec<bool> {
        let mut chosen = vec![false; self.of_file.len()];
        for f in files {
            chosen[self.of_file[f]] = true;
        }
        self.of_file.iter().map(|&c| chosen[c]).collect()
    }
}

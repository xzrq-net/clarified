//! Mixed retirement boundaries. With 64 KiB sectors, every two blocks
//! saved buy one additional physical piece.
use clarified::plan::{AllocId, Role, Source, plan, plan_with_copies};

use crate::sim::{check_copies, simulate};
use crate::world::{Kind, World, data, owner, prealloc};

const B: u64 = 65536;

/// A contiguous destination with a prefix in a source-only file.
fn prefix(n: u64, matched: u64, refs: usize) -> World {
    let mut w = World::with_block_size(B);
    let content: Vec<_> = (0..n as u32).collect();
    let x = w.plain(&content);
    let y = w.plain(&content[..matched as usize]);
    let s = w.file(
        matched * B,
        Role::SourceOnly,
        owner(0),
        &[data(0, matched, y, 0)],
    );
    for _ in 0..refs {
        let d = w.rw(n, &[data(0, n, x, 0)]);
        w.equal(d, 0, s, 0, matched);
    }
    w
}

#[test]
fn writes_at_most_the_net_saving_once_across_snapshots() {
    let mut w = prefix(8, 4, 2);
    w.model.files[2].inode = w.model.files[1].inode;
    assert!(plan(&w.model()).unwrap().groups.is_empty());
    let (p, after) = check_copies(&w);
    assert_eq!(p.groups.len(), 1);
    let g = &p.groups[0];
    assert_eq!(g.retired_bytes, Some(8 * B));
    assert_eq!(g.written_bytes, 4 * B);
    assert_eq!(g.logical_bytes(), 16 * B);
    assert_eq!(g.copies().len(), 1);
    assert_eq!(g.copies()[0].scratch_offset, 5 * B);
    assert_eq!(after.content[2], [4, 5, 6, 7]);
    assert!(
        g.actions[2..]
            .iter()
            .all(|a| a.src == Source::Scratch && a.src_alloc == AllocId(2))
    );
    // Same logical footprint, less space retired on disk.
    w.model.allocations[0].disk_bytes = Some(7 * B);
    assert!(check_copies(&w).0.groups.is_empty());
}

#[test]
fn costs_are_charged_to_the_net_gain() {
    // Either reference alone fits the per-file bound.
    assert_eq!(check_copies(&prefix(5, 3, 1)).0.groups.len(), 1);
    assert!(check_copies(&prefix(5, 3, 2)).0.groups.is_empty());
    let mut w = prefix(6, 4, 2);
    assert_eq!(check_copies(&w).0.groups.len(), 1);
    w.model.node_size = 4 * B;
    w.model.files[2].inode = w.model.files[1].inode;
    assert!(check_copies(&w).0.groups.is_empty());
    // Y has three unused blocks. D's share for the three it takes
    // amounts to three under gross accounting and less than two net.
    let mut w = prefix(5, 3, 1);
    w.model.allocations[1].disk_bytes = Some(6 * B);
    assert!(check_copies(&w).0.groups.is_empty());
}

#[test]
fn overlapping_reads_and_separate_gaps() {
    let mut w = World::with_block_size(B);
    let x = w.plain(&(0..14).collect::<Vec<_>>());
    let y = w.plain(&[4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let s = w.file(9 * B, Role::SourceOnly, owner(0), &[data(0, 9, y, 0)]);
    // The first gap can only be read through two references. (D may hold on to
    // the block of the copy that it doesn't use: its share of the gain is more.)
    w.rw(3, &[data(0, 3, x, 0)]);
    let d = w.rw(13, &[data(0, 13, x, 1)]);
    w.equal(d, 3, s, 0, 9);
    let (p, after) = check_copies(&w);
    let g = &p.groups[0];
    assert_eq!(g.written_bytes, 5 * B);
    assert_eq!(g.copies().len(), 3);
    assert_eq!(&after.content[2..], &[vec![0, 1, 2, 3], vec![13]]);
}

#[test]
fn a_partial_last_block_is_the_end_of_scratch() {
    let mut w = prefix(6, 5, 2);
    for f in &mut w.model.files[1..] {
        f.size -= 1;
    }
    let (p, _) = check_copies(&w);
    let g = &p.groups[0];
    assert_eq!(g.written_bytes, B);
    assert_eq!((g.copies().len(), g.copies()[0].len), (1, B - 1));
    // Files that end at different places in it, or go on past it.
    w.model.files[1].size -= 1;
    assert!(check_copies(&w).0.groups.is_empty());
    w.model.files[1].size += 2;
    assert!(check_copies(&w).0.groups.is_empty());
    // Another gap after it.
    let mut w = World::with_block_size(B);
    let x = w.plain(&(0..14).collect::<Vec<_>>());
    let y = w.plain(&(0..4).collect::<Vec<_>>());
    let z = w.plain(&(5..13).collect::<Vec<_>>());
    let s = w.file(
        12 * B,
        Role::SourceOnly,
        owner(0),
        &[data(0, 4, y, 0), data(4, 8, z, 0)],
    );
    let (a, b) = (w.rw(5, &[data(0, 5, x, 0)]), w.rw(9, &[data(0, 9, x, 5)]));
    w.equal(a, 0, s, 0, 4);
    w.equal(b, 0, s, 4, 8);
    assert_eq!(check_copies(&w).0.groups.len(), 1);
    w.model.files[a.0].size -= 1;
    assert!(check_copies(&w).0.groups.is_empty());
}

#[test]
fn no_copy_without_authority() {
    for kind in [
        Kind::Asserted,
        Kind::Outside,
        Kind::Unknown,
        Kind::Stale,
        Kind::Unidentified,
    ] {
        let mut w = prefix(6, 5, 1);
        w.census[0] = kind;
        assert!(check_copies(&w).0.groups.is_empty());
    }
    let mut w = prefix(6, 5, 1);
    for f in &mut w.model.files {
        f.compat.nodatasum = true;
    }
    assert!(check_copies(&w).0.groups.is_empty());
    let mut w = prefix(6, 5, 1);
    w.file(B, Role::Both, owner(1), &[data(0, 1, AllocId(0), 5)]);
    assert!(check_copies(&w).0.groups.is_empty());
    let mut w = prefix(6, 5, 1);
    w.rw(1, &[prealloc(0, 1, AllocId(0), 5)]);
    assert!(check_copies(&w).0.groups.is_empty());
}

#[test]
fn mixed_retirement_can_enable_an_ordinary_one() {
    let mut w = World::with_block_size(B);
    let x = w.plain(&[0, 1, 2, 3, 4, 5, 6, 7]);
    let a = w.plain(&[0, 1]);
    let b = w.plain(&[2, 3, 4, 5, 6]);
    let z = w.plain(&[0, 1]);
    let d = w.rw(8, &[data(0, 8, x, 0)]);
    let s = w.file(
        7 * B,
        Role::SourceOnly,
        owner(0),
        &[data(0, 2, a, 0), data(2, 5, b, 0)],
    );
    let f = w.rw(2, &[data(0, 2, z, 0)]);
    // Holding X would waste six blocks. Once D references A, F can
    // take it through D even though F has no direct edge to S.
    w.equal(f, 0, d, 0, 2);
    w.equal(d, 0, s, 0, 7);
    let (p, _) = check_copies(&w);
    let groups: Vec<_> = p
        .groups
        .iter()
        .map(|g| (g.round, g.retires, g.written_bytes))
        .collect();
    assert_eq!(groups, [(0, x, B), (1, z, 0)]);
}

/// Scattered references are in many leaves, and a snapshot gets all of them
/// anew, though nothing ends up in more pieces.
#[test]
fn scattered_references_cost_all_their_leaves() {
    let world = |n: u64, snapshot: bool| {
        let mut w = World::with_block_size(4096);
        let x = w.plain(&(0..33).collect::<Vec<_>>());
        let y = w.plain(&(0..32).collect::<Vec<_>>());
        let s = w.file(32 * 4096, Role::SourceOnly, owner(0), &[data(0, 32, y, 0)]);
        let mut exts = vec![data(0, 32, x, 0)];
        exts.extend((0..n).map(|i| data(33 + 2 * i, 1, x, 32)));
        let d = w.rw(33 + 2 * n, &exts);
        w.equal(d, 0, s, 0, 32);
        if snapshot {
            let e = w.rw(33 + 2 * n, &exts);
            w.model.files[e.0].inode = w.model.files[d.0].inode;
            w.equal(e, 0, s, 0, 32);
        }
        w
    };
    assert_eq!(check_copies(&world(2048, false)).0.groups.len(), 1);
    assert_eq!(check_copies(&world(100, true)).0.groups.len(), 1);
    assert!(check_copies(&world(2048, true)).0.groups.is_empty());
}

/// Each retirement makes the source for the next: a round for every one.
#[test]
fn rounds_that_copy_are_bounded() {
    let mut w = World::with_block_size(B);
    let y = w.plain(&[1]);
    let mut prev = w.file(B, Role::SourceOnly, owner(0), &[data(0, 1, y, 0)]);
    for i in 0..40 {
        let mut content = vec![0; 8];
        (content[0], content[1]) = (1, i + 2);
        let x = w.plain(&content);
        let d = w.rw(3, &[data(0, 1, x, 0), data(2, 1, x, 1)]);
        w.equal(d, 0, prev, 0, 1);
        prev = d;
    }
    let p = plan_with_copies(&w.model()).unwrap();
    assert!(p.copies_cut_short);
    assert_eq!(p.groups.len(), 32);
    simulate(&w, &p).unwrap();
}

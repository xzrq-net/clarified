//! Hand-written cases. Each runs through the simulator's checks and the fixed
//! point check (`sim::check`), then pins the expected outcome.

use clarified::plan::{
    AllocId, Diagnostic, FileId, ModelError, Obstacle, Plan, Role, Shortfall, plan,
};

use crate::sim::check;
use crate::world::{B, Ext, Kind, World, data, owner, prealloc};

/// (round, retired allocation) per group.
fn retired(p: &Plan) -> Vec<(u32, usize)> {
    p.groups.iter().map(|g| (g.round, g.retires.0)).collect()
}

/// Actions in blocks: (src file, src block, dst file, dst block, blocks,
/// src alloc).
fn actions(p: &Plan) -> Vec<(usize, u64, usize, u64, u64, usize)> {
    actions_in(p, B)
}

/// [`actions`], in blocks of `bs` bytes.
fn actions_in(p: &Plan, bs: u64) -> Vec<(usize, u64, usize, u64, u64, usize)> {
    p.groups
        .iter()
        .flat_map(|g| &g.actions)
        .map(|a| {
            (
                a.src.0,
                a.src_offset / bs,
                a.dst.0,
                a.dst_offset / bs,
                a.len.div_ceil(bs),
                a.src_alloc.0,
            )
        })
        .collect()
}

#[test]
fn two_copies_keep_the_lower_index() {
    let mut w = World::default();
    let x = w.plain(&[1, 2, 3]);
    let y = w.plain(&[1, 2, 3]);
    let f = w.rw(3, &[data(0, 3, x, 0)]);
    let g = w.rw(3, &[data(0, 3, y, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, 1)]);
    assert_eq!(actions(&p), [(0, 0, 1, 0, 3, 0)]);
    assert_eq!(p.groups[0].retired_bytes, Some(3 * B));
    assert_eq!(p.groups[0].logical_bytes(), 3 * B);
}

#[test]
fn abc_clique_retires_into_one_copy_in_one_round() {
    let mut w = World::default();
    let allocs: Vec<_> = (0..3).map(|_| w.plain(&[7, 8])).collect();
    let files: Vec<_> = allocs
        .iter()
        .map(|&a| w.rw(2, &[data(0, 2, a, 0)]))
        .collect();
    w.whole(files[0], files[1]);
    w.whole(files[1], files[2]);
    w.whole(files[0], files[2]);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, 2), (0, 1)]);
    assert!(
        p.groups
            .iter()
            .flat_map(|g| &g.actions)
            .all(|a| a.src_alloc == AllocId(0))
    );
}

#[test]
fn star_through_a_hub_that_is_retired_takes_two_rounds() {
    // Hub C (alloc 2) is equal to A and B; A and B aren't directly paired.
    // Round 0 retires C onto A; B can't use C as a source until C's file
    // references A, so B is retired in round 1.
    let mut w = World::default();
    let allocs: Vec<_> = (0..3).map(|_| w.plain(&[7, 8])).collect();
    let files: Vec<_> = allocs
        .iter()
        .map(|&a| w.rw(2, &[data(0, 2, a, 0)]))
        .collect();
    w.whole(files[2], files[0]);
    w.whole(files[2], files[1]);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, 2), (1, 1)]);
    let last = &p.groups[1].actions[0];
    assert_eq!((last.src, last.src_alloc), (files[2], AllocId(0)));
}

#[test]
fn a_partly_preallocated_allocation_is_no_source() {
    // F wrote 2 blocks of a 4-block preallocation: the unwritten tail
    // references the same allocation X. Sharing X would cost F the tail's
    // reservation, and X can't be retired, so G keeps its Y.
    let mut w = World::default();
    let x = w.plain(&[1, 2, 0, 0]);
    let y = w.plain(&[1, 2]);
    let f = w.rw(4, &[data(0, 2, x, 0), prealloc(2, 2, x, 2)]);
    let g = w.rw(4, &[data(0, 2, y, 0)]); // a hole after 2 blocks
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(retired(&p), []);
    assert_eq!(
        unretired(&p),
        [
            (x.0, Obstacle::Prealloc { file: f }),
            (y.0, Obstacle::UnfitSource)
        ]
    );
}

#[test]
fn nor_is_one_that_is_not_identified() {
    let mut w = World::default();
    let x = w.alloc(&[1, 2], Some(2 * B), Kind::Unidentified);
    let y = w.plain(&[1, 2]);
    let f = w.rw(2, &[data(0, 2, x, 0)]);
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(retired(&p), []);
    assert!(unretired(&p).contains(&(y.0, Obstacle::UnfitSource)));
}

#[test]
fn nor_is_one_preallocated_past_eof() {
    // F's X goes on past EOF, unwritten; F2's X2 doesn't, and is the source.
    let mut w = World::default();
    let x = w.plain(&[1, 2, 0]);
    let y = w.plain(&[1, 2]);
    let f = w.rw(2, &[data(0, 2, x, 0), prealloc(2, 1, x, 2)]);
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    assert_eq!(retired(&check(&w)), []);
    let x2 = w.plain(&[1, 2]);
    let f2 = w.rw(2, &[data(0, 2, x2, 0)]);
    w.class(&[f, g, f2]);
    let p = check(&w);
    assert_eq!(p.groups.len(), 1);
    assert_ne!(p.groups[0].retires, x);
    assert_ne!(p.groups[0].actions[0].src_alloc, x);
}

#[test]
fn a_file_holds_on_to_nothing_that_it_uses_less_than_half_of() {
    // F's one block is in S's large allocation. Were S deleted, F would keep
    // all of it, for the one block it saves now.
    let mut w = World::default();
    let large = w.plain(&[1, 2, 3, 4]);
    let small = w.plain(&[1]);
    let s = w.rw(4, &[data(0, 4, large, 0)]);
    let f = w.rw(1, &[data(0, 1, small, 0)]);
    w.equal(s, 0, f, 0, 1);
    let p = check(&w);
    assert_eq!(retired(&p), []);
    assert_eq!(unretired(&p)[0], (large.0, Obstacle::NoSource));
    assert_eq!(unretired(&p)[1], (small.0, Obstacle::UnfitSource));

    // Half of it will do.
    let mut w = World::default();
    let large = w.plain(&[1, 2, 3, 4]);
    let small = w.plain(&[1, 2]);
    let s = w.rw(4, &[data(0, 4, large, 0)]);
    let f = w.rw(2, &[data(0, 2, small, 0)]);
    w.equal(s, 0, f, 0, 2);
    assert_eq!(retired(&check(&w)), [(0, small.0)]);
}

#[test]
fn a_block_has_a_use_for_one_copy_only() {
    // The large allocation has F's block three times, but F can share one.
    let mut w = World::default();
    let large = w.plain(&[1, 1, 1, 2]);
    let small = w.plain(&[1]);
    let s = w.rw(4, &[data(0, 4, large, 0)]);
    let f = w.rw(1, &[data(0, 1, small, 0)]);
    for copy in 0..3 {
        w.equal(s, copy, f, 0, 1);
    }
    let p = check(&w);
    assert!(!retired(&p).contains(&(0, small.0)));
}

#[test]
fn what_a_file_has_equal_data_for_is_no_waste() {
    // G is a copy of S in four allocations: each frees only a quarter of S's,
    // but G has a use for all of it.
    let mut w = World::default();
    let large = w.plain(&[1, 2, 3, 4]);
    let small: Vec<_> = (1..=4).map(|c| w.plain(&[c])).collect();
    let s = w.rw(4, &[data(0, 4, large, 0)]);
    let g: Vec<_> = (0..).zip(&small).map(|(i, &a)| data(i, 1, a, 0)).collect();
    let g = w.rw(4, &g);
    w.census[large.0] = Kind::Outside;
    w.whole(s, g);
    assert_eq!(check(&w).groups.len(), 4);
}

#[test]
fn a_file_that_holds_an_allocation_may_take_more_of_it() {
    let mut w = World::default();
    let large = w.plain(&[1, 2, 3, 4]);
    let small = w.plain(&[1]);
    let s = w.rw(4, &[data(0, 4, large, 0)]);
    let f = w.rw(2, &[data(0, 1, small, 0), data(1, 1, large, 3)]);
    w.equal(s, 0, f, 0, 1);
    assert_eq!(retired(&check(&w)), [(0, small.0)]);
}

#[test]
fn snapshots_are_not_given_leaves_worth_more_than_the_data() {
    // The same file in 1 + n writable snapshots, and a copy elsewhere, which
    // can't be retired. Each snapshot but one gets a leaf of its own, which counts
    // for four: 16 blocks.
    let plan_with = |snapshots: usize| {
        let mut w = World::default(); // tree blocks as large as 4 data blocks
        let x = w.plain(&[1; 32]);
        let y = w.alloc(&[1; 32], Some(32 * B), Kind::Outside);
        let mut files = vec![w.rw(32, &[data(0, 32, y, 0)])];
        for _ in 0..=snapshots {
            let file = w.rw(32, &[data(0, 32, x, 0)]);
            w.model.files[file.0].inode = 1000;
            files.push(file);
        }
        w.class(&files);
        check(&w)
    };
    assert_eq!(retired(&plan_with(1)), [(0, 0)]);
    let p = plan_with(2);
    assert_eq!(retired(&p), []);
    let cost = 32 * B;
    assert_eq!(unretired(&p)[0], (0, Obstacle::Metadata { cost }));
}

#[test]
fn what_can_be_retired_of_a_file_shares_its_leaves() {
    // A file in 11 writable snapshots: 40 blocks in allocations of 5, of which
    // the first `equal` have copies elsewhere. Redirecting them gives ten
    // snapshots a leaf, which counts for just under 40 blocks.
    let plan_with = |equal: u64| {
        let mut w = World::default();
        w.model.node_size = B - 8;
        let content: Vec<u32> = (1..=40).collect();
        let y = w.alloc(&content, Some(40 * B), Kind::Outside);
        let extents: Vec<_> = (0..40)
            .step_by(5)
            .map(|at| data(at, 5, w.plain(&content[at as usize..][..5]), 0))
            .collect();
        let copy = w.rw(40, &[data(0, 40, y, 0)]);
        let mut members = vec![(copy, 0)];
        for _ in 0..11 {
            let file = w.rw(40, &extents);
            w.model.files[file.0].inode = 1000;
            members.push((file, 0));
        }
        w.run(&members, equal);
        check(&w)
    };
    // As one, eight allocations are worth it, but none is by itself.
    assert_eq!(plan_with(40).groups.len(), 8);
    let short = plan_with(35);
    assert_eq!(retired(&short), []);
    // A seventh of 40 leaves less a few bytes each.
    let cost = (4 * 10 * (B - 8)).div_ceil(7);
    let refused = |u: &&(usize, Obstacle)| u.1 == Obstacle::Metadata { cost };
    assert_eq!(unretired(&short).iter().filter(refused).count(), 7);
}

#[test]
fn an_allocation_pays_for_every_file_with_snapshots() {
    // X is reflinked into `files` files, each in two writable snapshots: a leaf, which
    // counts for 16 blocks, for each. It frees its 32 blocks only once.
    let plan_with = |files: u64| {
        let mut w = World::default();
        let x = w.plain(&[1; 32]);
        let y = w.alloc(&[1; 32], Some(32 * B), Kind::Outside);
        let mut members = vec![w.rw(32, &[data(0, 32, y, 0)])];
        for n in 0..2 * files {
            let file = w.rw(32, &[data(0, 32, x, 0)]);
            w.model.files[file.0].inode = 1000 + n / 2;
            members.push(file);
        }
        w.class(&members);
        check(&w).groups.len()
    };
    assert_eq!((plan_with(1), plan_with(2)), (1, 0));
}

#[test]
fn many_small_shares_are_not_rounded_up_to_too_much() {
    // 129 blocks in one leaf, in nine writable snapshots: 8 leaves of 4 blocks, each
    // counting for four, are 128 blocks.
    let mut w = World::default();
    let content: Vec<u32> = (0..129).collect();
    let y = w.alloc(&content, Some(129 * B), Kind::Outside);
    let mut members = vec![(w.rw(129, &[data(0, 129, y, 0)]), 0)];
    let extents: Vec<_> = (0..129)
        .map(|i| data(i, 1, w.plain(&[i as u32]), 0))
        .collect();
    for _ in 0..9 {
        let file = w.rw(129, &extents);
        w.model.files[file.0].inode = 1000;
        members.push((file, 0));
    }
    w.run(&members, 129);
    assert_eq!(check(&w).groups.len(), 129);
}

#[test]
fn a_leaf_is_paid_for_by_what_is_in_it() {
    // 51 items to a leaf: the large Y is in the first, and X, of one block, in the
    // second. A leaf counts for 4 blocks, which Y is worth, and X isn't.
    let mut w = World::default();
    w.model.node_size = B;
    let content: Vec<u32> = (0..64 + 51 + 1).collect();
    let y = w.plain(&content[..64]);
    let mut extents = vec![data(0, 64, y, 0)];
    extents.extend((64..115).map(|i| data(i, 1, w.plain(&[i as u32]), 0)));
    let x = w.plain(&content[115..]);
    extents.push(data(115, 1, x, 0));
    let copy = w.alloc(&content[..64], Some(64 * B), Kind::Outside);
    let copy = w.rw(64, &[data(0, 64, copy, 0)]);
    let copy_of_x = w.alloc(&content[115..], Some(B), Kind::Outside);
    let copy_of_x = w.rw(1, &[data(0, 1, copy_of_x, 0)]);
    let f: Vec<_> = (0..2).map(|_| w.rw(116, &extents)).collect();
    w.model.files[f[1].0].inode = w.model.files[f[0].0].inode;
    w.run(&[(copy, 0), (f[0], 0), (f[1], 0)], 64);
    w.run(&[(copy_of_x, 0), (f[0], 115), (f[1], 115)], 1);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, y.0)]);
    let cost = 4 * B;
    assert!(unretired(&p).contains(&(x.0, Obstacle::Metadata { cost })));
}

#[test]
fn what_is_refused_pays_for_nothing() {
    // File F has X (one block) and Y (16 blocks), in two writable snapshots, and so has
    // G, but only Y. Y would pay for most of F's leaf, but can't pay for G's, too. Then
    // X alone isn't worth a leaf.
    let mut w = World::default();
    let content: Vec<u32> = (0..17).collect();
    let (x, y) = (w.plain(&content[..1]), w.plain(&content[1..]));
    let copy = w.alloc(&content, Some(17 * B), Kind::Outside);
    let copy = w.rw(17, &[data(0, 17, copy, 0)]);
    let (mut f, mut g) = (vec![(copy, 0)], vec![(copy, 1)]);
    for _ in 0..2 {
        f.push((w.rw(17, &[data(0, 1, x, 0), data(1, 16, y, 0)]), 0));
        g.push((w.rw(16, &[data(0, 16, y, 0)]), 0));
        w.model.files[f.last().unwrap().0.0].inode = 1000;
        w.model.files[g.last().unwrap().0.0].inode = 1001;
    }
    w.run(&f, 17);
    w.run(&g, 16);
    assert_eq!(retired(&check(&w)), []);
}

#[test]
fn what_stays_pays_for_nothing() {
    // F has X (one block) and Y (64), in two writable snapshots. Y could be retired and
    // pay for the leaf, but G's copy of it, with fewer references, goes instead. X alone
    // isn't worth a leaf.
    let mut w = World::default();
    let content: Vec<u32> = (0..65).collect();
    let (x, y) = (w.plain(&content[..1]), w.plain(&content[1..]));
    let z = w.plain(&content[1..]);
    let copy = w.alloc(&content[..1], Some(B), Kind::Outside);
    let copy = w.rw(1, &[data(0, 1, copy, 0)]);
    let g = w.rw(64, &[data(0, 64, z, 0)]);
    let f: Vec<_> = (0..2)
        .map(|_| w.rw(65, &[data(0, 1, x, 0), data(1, 64, y, 0)]))
        .collect();
    w.model.files[f[1].0].inode = w.model.files[f[0].0].inode;
    w.run(&[(copy, 0), (f[0], 0), (f[1], 0)], 1);
    w.run(&[(g, 0), (f[0], 1), (f[1], 1)], 64);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, z.0)]);
    let cost = 16 * B;
    assert!(unretired(&p).contains(&(x.0, Obstacle::Metadata { cost })));
}

#[test]
fn what_one_snapshot_has_for_itself_pays_for_nothing() {
    // Y is only in one snapshot, so it costs no leaf. X, in both, does.
    let mut w = World::default();
    let content: Vec<u32> = (0..65).collect();
    let (x, y) = (w.plain(&content[..1]), w.plain(&content[1..]));
    let copy = w.alloc(&content, Some(65 * B), Kind::Outside);
    let copy = w.rw(65, &[data(0, 65, copy, 0)]);
    let f = w.rw(65, &[data(0, 1, x, 0), data(1, 64, y, 0)]);
    let g = w.rw(65, &[data(0, 1, x, 0)]);
    w.model.files[g.0].inode = w.model.files[f.0].inode;
    w.whole(copy, f);
    w.equal(copy, 0, g, 0, 1);
    assert_eq!(retired(&check(&w)), [(0, y.0)]);
}

/// Three writable snapshots of a file of `extents`, 32 blocks each, and a copy
/// of its `content` that can't be retired.
fn three_snapshots(w: &mut World, content: &[u32], extents: &[Ext]) {
    let y = w.alloc(content, Some(32 * B), Kind::Outside);
    let mut files = vec![w.rw(32, &[data(0, 32, y, 0)])];
    for _ in 0..3 {
        let file = w.rw(32, extents);
        w.model.files[file.0].inode = 1000;
        files.push(file);
    }
    w.class(&files);
}

#[test]
fn an_allocation_bears_the_leaves_of_a_file_that_is_all_its_own() {
    let mut w = World::default();
    let x = w.plain(&[7]);
    let extents: Vec<_> = (0..32).map(|i| data(i, 1, x, 0)).collect();
    three_snapshots(&mut w, &[7; 32], &extents);
    let p = check(&w);
    assert_eq!(retired(&p), []);
    let cost = 32 * B;
    assert_eq!(unretired(&p)[0], (x.0, Obstacle::Metadata { cost }));
}

#[test]
fn only_snapshots_cost_leaves() {
    // One allocation is also in another file, which shares none.
    let mut w = World::default();
    w.model.node_size = 2 * B;
    let content: Vec<u32> = (1..=32).collect();
    let xs: Vec<_> = content.iter().map(|&c| w.plain(&[c])).collect();
    let extents: Vec<_> = (0..).zip(&xs).map(|(i, &x)| data(i, 1, x, 0)).collect();
    three_snapshots(&mut w, &content, &extents);
    let z = w.alloc(&[1], Some(B), Kind::Outside);
    let copy = w.rw(1, &[data(0, 1, z, 0)]);
    let other = w.rw(1, &[data(0, 1, xs[0], 0)]);
    w.whole(copy, other);
    assert_eq!(check(&w).groups.len(), 32);
}

#[test]
fn prealloc_and_holes_are_never_sources() {
    // G's data is zeros; F has a hole and prealloc there. Nothing to do:
    // G's allocation can't get a source for any block.
    let mut w = World::default();
    let x = w.plain(&[0]);
    let y = w.plain(&[0, 0]);
    let f = w.rw(2, &[prealloc(1, 1, x, 0)]);
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    assert_eq!(retired(&check(&w)), []);
}

#[test]
fn bookended_allocation_is_retired_before_the_whole_copy() {
    // F's X had its middle overwritten by Y: X is 4 blocks on disk but only
    // 2 are referenced. G holds the same content in one allocation Z, which
    // has a lower density of waste, so X and Y go and Z stays.
    let mut w = World::default();
    let z = w.plain(&[1, 2, 3, 4]);
    let x = w.plain(&[1, 9, 9, 4]);
    let y = w.plain(&[2, 3]);
    let f = w.rw(4, &[data(0, 1, x, 0), data(1, 2, y, 0), data(3, 1, x, 3)]);
    let g = w.rw(4, &[data(0, 4, z, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, x.0), (0, y.0)]);
    let saved: u64 = p.groups.iter().filter_map(|g| g.retired_bytes).sum();
    assert_eq!(saved, 6 * B);
}

#[test]
fn file_referencing_one_allocation_twice() {
    // F = [X][X] (X reflinked twice), G = [YY] holding the same 4 blocks in
    // one allocation. Retiring Y saves 4 blocks, retiring X only 2: Y goes.
    let mut w = World::with_block_size(64 << 10); // two make an extent
    let x = w.plain(&[1, 2]);
    let y = w.plain(&[1, 2, 1, 2]);
    let f = w.rw(4, &[data(0, 2, x, 0), data(2, 2, x, 0)]);
    let g = w.rw(4, &[data(0, 4, y, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, y.0)]);
    assert_eq!(
        actions_in(&p, w.bs()),
        [(0, 0, 1, 0, 2, 0), (0, 2, 1, 2, 2, 0)]
    );
}

#[test]
fn both_references_of_a_twice_referenced_allocation_are_redirected() {
    // F = [X][X], G = [Y][Z] with Y and Z each a copy of X, X larger on disk
    // (bookend waste): retiring X must redirect both of F's references.
    let mut w = World::default();
    let y = w.plain(&[1, 2]);
    let x = w.alloc(&[1, 2, 9, 9], Some(4 * B), Kind::Complete);
    let f = w.rw(4, &[data(0, 2, x, 0), data(2, 2, x, 0)]);
    let g = w.rw(4, &[data(0, 2, y, 0), data(2, 2, y, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, x.0)]);
    assert_eq!(p.groups[0].actions.len(), 2);
}

#[test]
fn within_file_reflink_is_already_shared() {
    // Rule 5: F's two halves already map the same bytes.
    let mut w = World::default();
    let x = w.plain(&[1, 2]);
    let f = w.rw(4, &[data(0, 2, x, 0), data(2, 2, x, 0)]);
    w.equal(f, 0, f, 2, 2);
    assert_eq!(retired(&check(&w)), []);
}

#[test]
fn within_file_duplicates_and_overlapping_runs() {
    // F = [X:a][Y:a a], with F[0..2) = F[1..3) overlapping. Y's blocks both
    // take X's one block as a source, in two non-overlapping actions.
    let mut w = World::with_block_size(64 << 10); // two make an extent
    let x = w.plain(&[5]);
    let y = w.plain(&[5, 5]);
    let f = w.rw(3, &[data(0, 1, x, 0), data(1, 2, y, 0)]);
    w.equal(f, 0, f, 1, 2);
    w.equal(f, 0, f, 2, 1);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, y.0)]);
    assert_eq!(
        actions_in(&p, w.bs()),
        [(0, 0, 0, 1, 1, 0), (0, 0, 0, 2, 1, 0)]
    );
}

#[test]
fn source_only_file_is_a_source_but_pins_what_it_holds() {
    // O and its source-only reflink S share X. P is a copy with Y, paired
    // only with S. Y is retired onto X, which stays.
    let mut w = World::default();
    let x = w.plain(&[1, 2]);
    let y = w.plain(&[1, 2]);
    let _o = w.rw(2, &[data(0, 2, x, 0)]);
    let s = w.file(2 * B, Role::SourceOnly, owner(0), &[data(0, 2, x, 0)]);
    let pf = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(pf, s);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, y.0)]);
    assert_eq!(p.groups[0].actions[0].src, s);
}

#[test]
fn source_only_copies_alone_do_nothing() {
    let mut w = World::default();
    let x = w.plain(&[1]);
    let y = w.plain(&[1]);
    let f = w.file(B, Role::SourceOnly, owner(0), &[data(0, 1, x, 0)]);
    let g = w.file(B, Role::SourceOnly, owner(0), &[data(0, 1, y, 0)]);
    w.whole(f, g);
    assert_eq!(retired(&check(&w)), []);
}

#[test]
fn incompatible_pairs_are_not_planned() {
    let mut w = World::default();
    let x = w.plain(&[1]);
    let y = w.plain(&[1]);
    let f = w.file(B, Role::Both, owner(1), &[data(0, 1, x, 0)]);
    let g = w.file(B, Role::Both, owner(2), &[data(0, 1, y, 0)]);
    w.whole(f, g);
    assert_eq!(retired(&check(&w)), []);
    // With --cross-owner the builder gives them one class.
    w.model.files[g.0].compat = w.model.files[f.0].compat;
    assert_eq!(retired(&check(&w)), [(0, 1)]);
}

#[test]
fn incomplete_census_is_never_retired_but_is_a_source() {
    let mut w = World::default();
    let y = w.plain(&[1, 2]);
    let x = w.alloc(&[1, 2], Some(2 * B), Kind::Unknown);
    let f = w.rw(2, &[data(0, 2, x, 0)]);
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, y.0)]);
    assert_eq!(p.groups[0].actions[0].src_alloc, x);
}

#[test]
fn unprivileged_whole_files_have_unknown_retired_bytes() {
    // Unprivileged model: one allocation per file, size unknown; SHARED
    // files have an incomplete census.
    let mut w = World::default();
    let fa = w.alloc(&[3, 4], None, Kind::Asserted);
    let fb = w.alloc(&[3, 4], None, Kind::Asserted);
    let fc = w.alloc(&[3, 4], None, Kind::Unknown);
    let a = w.rw(2, &[data(0, 2, fa, 0)]);
    let b = w.rw(2, &[data(0, 2, fb, 0)]);
    let c = w.rw(2, &[data(0, 2, fc, 0)]);
    w.whole(a, b);
    w.whole(a, c);
    w.whole(b, c);
    let p = check(&w);
    // C is shared elsewhere, so it stays anyway: A and B both go onto it,
    // although A has the lower index.
    assert_eq!(retired(&p), [(0, fb.0), (0, fa.0)]);
    assert!(
        p.groups
            .iter()
            .all(|g| g.retired_bytes.is_none() && g.logical_bytes() == 2 * B)
    );
}

#[test]
fn unprivileged_fiemap_extents_stay_separate_pieces() {
    // S's data is in three FIEMAP extents, so its synthetic allocation
    // offsets leave a block gap after each. D is one extent. Using S as the
    // source would take D from 1 piece to 3 (the bound allows 2).
    let mut w = World::default();
    let fs = w.alloc(&[1, 0, 2, 0, 3], None, Kind::Unknown);
    let fd = w.alloc(&[1, 2, 3], None, Kind::Asserted);
    let s = w.file(
        3 * B,
        Role::SourceOnly,
        owner(0),
        &[data(0, 1, fs, 0), data(1, 1, fs, 2), data(2, 1, fs, 4)],
    );
    let d = w.rw(3, &[data(0, 3, fd, 0)]);
    w.whole(s, d);
    assert_eq!(retired(&check(&w)), []);
}

#[test]
fn unwritten_extent_in_unprivileged_model_leaves_the_file_out() {
    let mut w = World::default();
    let fa = w.alloc(&[3, 0], None, Kind::Asserted);
    let fb = w.alloc(&[3], None, Kind::Asserted);
    let a = w.rw(1, &[data(0, 1, fa, 0), prealloc(1, 1, fa, 1)]); // UNWRITTEN past EOF
    let b = w.rw(1, &[data(0, 1, fb, 0)]);
    w.whole(a, b);
    assert_eq!(retired(&check(&w)), []);
}

#[test]
fn partial_eof_block_is_one_action_to_eof() {
    let mut w = World::default();
    let x = w.plain(&[1, 2, 3]);
    let y = w.plain(&[1, 2, 3]);
    let f = w.file(2 * B + 100, Role::Both, owner(0), &[data(0, 3, x, 0)]);
    let g = w.file(2 * B + 100, Role::Both, owner(0), &[data(0, 3, y, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(p.groups[0].actions[0].len, 2 * B + 100);
}

#[test]
fn reference_past_eof_pins_its_allocation() {
    let mut w = World::default();
    let x = w.plain(&[1, 2, 3]);
    let y = w.plain(&[1, 2]);
    let f = w.file(2 * B, Role::Both, owner(0), &[data(0, 3, x, 0)]); // truncated, item kept
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    assert_eq!(retired(&check(&w)), [(0, y.0)]);
}

#[test]
fn fragmented_copy_is_retired_onto_the_contiguous_one() {
    // D is one 64-block allocation; S is the same 256 KiB in 64 one-block
    // allocations. Retiring D onto S would make 64 pieces out of 1 (the bound
    // allows 3), so S's allocations are retired onto D instead.
    let mut w = World::default();
    let content: Vec<u32> = (1..=64).collect();
    let xd = w.plain(&content);
    let pieces: Vec<_> = content.iter().map(|&c| w.plain(&[c])).collect();
    let d = w.rw(64, &[data(0, 64, xd, 0)]);
    let exts: Vec<_> = pieces
        .iter()
        .enumerate()
        .map(|(i, &a)| data(i as u64, 1, a, 0))
        .collect();
    let s = w.rw(64, &exts);
    w.whole(d, s);
    let p = check(&w);
    assert_eq!(p.groups.len(), 64);
    assert!(p.groups.iter().all(|g| g.retires != xd));
}

#[test]
fn already_fragmented_destination_may_stay_as_fragmented() {
    // X is 64 blocks on disk, but only its first block is still referenced,
    // 40 times over in D. S holds the same 40 blocks in 40 allocations.
    // Retiring X onto S keeps D at 40 pieces, which the bound allows, and
    // saves 64 blocks rather than S's 40.
    let mut w = World::default();
    let mut xs = vec![7];
    xs.resize(64, 9);
    let x = w.alloc(&xs, Some(64 * B), Kind::Complete);
    let pieces: Vec<_> = (0..40).map(|_| w.plain(&[7])).collect();
    let d = w.rw(40, &(0..40).map(|i| data(i, 1, x, 0)).collect::<Vec<_>>());
    let s = w.rw(
        40,
        &pieces
            .iter()
            .enumerate()
            .map(|(i, &a)| data(i as u64, 1, a, 0))
            .collect::<Vec<_>>(),
    );
    w.whole(d, s);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, x.0)]);
    assert_eq!(p.groups[0].retired_bytes, Some(64 * B));
}

#[test]
fn compressed_source_is_not_penalized() {
    // D: one 1 MiB allocation; S: the same data compressed into 128 KiB
    // extents, offset by one block so every extent boundary is misaligned.
    let mut w = World::default();
    let n = 256 + 1;
    let content: Vec<u32> = (1..=n as u32).collect();
    let xd = w.plain(&content[1..]);
    let mut exts = Vec::new();
    let mut at = 0;
    while at < n {
        let len = 32.min(n - at);
        let a = w.alloc(
            &content[at as usize..(at + len) as usize],
            Some(B),
            Kind::Complete,
        );
        exts.push(data(at, len, a, 0));
        at += len;
    }
    let d = w.rw(256, &[data(0, 256, xd, 0)]);
    let s = w.rw(n, &exts);
    w.equal(d, 0, s, 1, 256);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, xd.0)]);
    assert_eq!(p.groups[0].actions.len(), 9);
}

#[test]
fn deterministic_under_input_order() {
    let mut w = World::default();
    let allocs: Vec<_> = (0..4).map(|_| w.plain(&[1, 2])).collect();
    let files: Vec<FileId> = allocs
        .iter()
        .map(|&a| w.rw(2, &[data(0, 2, a, 0)]))
        .collect();
    for i in 0..4 {
        for j in i + 1..4 {
            w.whole(files[i], files[j]);
        }
    }
    let p = plan(&w.model()).unwrap();
    let mut shuffled = w.model();
    shuffled.equal.reverse();
    for run in &mut shuffled.equal {
        run.members.reverse();
    }
    assert_eq!(plan(&shuffled).unwrap(), p);
}

#[test]
fn source_kept_anyway_is_preferred_over_one_a_later_round_would_retire() {
    // A's x is bookended (1 of 4 blocks used); B's y and Z's z hold A's
    // content. z can't be retired at all (its second block is unpaired), so x
    // goes onto z rather than onto y, and y goes onto z in the same round:
    // no block of A is remapped twice.
    let mut w = World::default();
    let y = w.plain(&[1]);
    let z = w.plain(&[1, 2]);
    let x = w.alloc(&[1, 9, 9, 9], Some(4 * B), Kind::Complete);
    let a = w.rw(1, &[data(0, 1, x, 0)]);
    let b = w.rw(1, &[data(0, 1, y, 0)]);
    let zf = w.rw(2, &[data(0, 2, z, 0)]);
    w.equal(a, 0, b, 0, 1);
    w.equal(a, 0, zf, 0, 1);
    w.equal(b, 0, zf, 0, 1);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, x.0), (0, y.0)]);
    assert!(
        p.groups
            .iter()
            .flat_map(|g| &g.actions)
            .all(|a| a.src_alloc == z)
    );
}

#[test]
fn equal_efficiency_retires_the_small_copies_onto_the_large_one() {
    // D: one 1 MiB allocation. S: the same data in eight 128 KiB ones. Either
    // way frees 1 MiB; retiring S's onto D leaves D's file in one piece.
    let mut w = World::default();
    let content: Vec<u32> = (1..=256).collect();
    let xd = w.plain(&content);
    let exts: Vec<_> = content
        .chunks(32)
        .enumerate()
        .map(|(i, c)| data(i as u64 * 32, 32, w.plain(c), 0))
        .collect();
    let d = w.rw(256, &[data(0, 256, xd, 0)]);
    let s = w.rw(256, &exts);
    w.whole(d, s);
    let p = check(&w);
    assert_eq!(p.groups.len(), 8);
    assert!(p.groups.iter().all(|g| g.retires != xd));
}

#[test]
fn class_of_identical_files_retires_onto_one_copy() {
    let mut w = World::default();
    let allocs: Vec<_> = (0..5).map(|_| w.plain(&[4, 5, 6])).collect();
    let files: Vec<_> = allocs
        .iter()
        .map(|&a| w.rw(3, &[data(0, 3, a, 0)]))
        .collect();
    w.class(&files);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, 4), (0, 3), (0, 2), (0, 1)]);
    assert!(
        p.groups
            .iter()
            .flat_map(|g| &g.actions)
            .all(|a| a.src_alloc == AllocId(0))
    );
}

#[test]
fn class_hub_is_the_member_with_the_most_data() {
    // The first member is sparse (a hole where the others have zeros), so it
    // can't relay; the hub is the next member, and both dense copies but one
    // are retired.
    let mut w = World::default();
    let sparse = w.plain(&[7]);
    let d1 = w.plain(&[7, 0]);
    let d2 = w.plain(&[7, 0]);
    let d3 = w.plain(&[7, 0]);
    let f0 = w.rw(2, &[data(0, 1, sparse, 0)]);
    let f1 = w.rw(2, &[data(0, 2, d1, 0)]);
    let f2 = w.rw(2, &[data(0, 2, d2, 0)]);
    let f3 = w.rw(2, &[data(0, 2, d3, 0)]);
    w.class(&[f0, f1, f2, f3]);
    let p = check(&w);
    let gone: Vec<usize> = retired(&p).iter().map(|r| r.1).collect();
    assert!(gone.contains(&d2.0) && gone.contains(&d3.0), "{p:#?}");
}

#[test]
fn compat_needs_same_owner_and_nodatasum() {
    use clarified::plan::Compat;
    let cases = [
        (owner(1), owner(1), true),
        (owner(1), owner(2), false),
        (
            Compat {
                owner: None,
                nodatasum: false,
            },
            Compat {
                owner: None,
                nodatasum: false,
            },
            true,
        ),
        (
            Compat {
                owner: None,
                nodatasum: false,
            },
            owner(1),
            false,
        ),
        (
            Compat {
                owner: Some(1),
                nodatasum: true,
            },
            owner(1),
            false,
        ),
    ];
    for (ca, cb, planned) in cases {
        let mut w = World::default();
        let x = w.plain(&[1]);
        let y = w.plain(&[1]);
        let f = w.file(B, Role::Both, ca, &[data(0, 1, x, 0)]);
        let g = w.file(B, Role::Both, cb, &[data(0, 1, y, 0)]);
        w.whole(f, g);
        assert_eq!(!check(&w).groups.is_empty(), planned, "{ca:?} {cb:?}");
    }
}

#[test]
fn census_must_account_for_exactly_the_references() {
    for (kind, retirable) in [
        (Kind::Complete, true),
        (Kind::Outside, false),
        (Kind::Stale, false),
        (Kind::Unknown, false),
        (Kind::Asserted, true),
    ] {
        let mut w = World::default();
        let x = w.plain(&[1]);
        let y = w.alloc(&[1], Some(B), kind);
        let f = w.rw(1, &[data(0, 1, x, 0)]);
        let g = w.rw(1, &[data(0, 1, y, 0)]);
        w.whole(f, g);
        assert_eq!(retired(&check(&w)) == [(0, y.0)], retirable, "{kind:?}");
    }
    // A census missing one of the model's references.
    let mut w = World::default();
    let x = w.plain(&[1]);
    let y = w.plain(&[1]);
    let f = w.rw(1, &[data(0, 1, x, 0)]);
    let g = w.rw(1, &[data(0, 1, y, 0)]);
    let h = w.rw(1, &[data(0, 1, y, 0)]);
    w.class(&[f, g, h]);
    let mut m = w.model();
    let clarified::plan::Census::Listed(refs) = &mut m.allocations[y.0].census else {
        unreachable!()
    };
    refs.pop();
    assert!(plan(&m).unwrap().groups.iter().all(|g| g.retires != y));
    // An unprivileged assertion about an allocation two files reference.
    let mut w = World::default();
    let x = w.plain(&[1]);
    let y = w.alloc(&[1], None, Kind::Asserted);
    let f = w.rw(1, &[data(0, 1, x, 0)]);
    let g = w.rw(1, &[data(0, 1, y, 0)]);
    let h = w.rw(1, &[data(0, 1, y, 0)]);
    w.class(&[f, g, h]);
    assert!(check(&w).groups.iter().all(|g| g.retires != y));
}

#[test]
fn bad_block_size_is_the_only_hard_error() {
    let mut w = World::default();
    let x = w.plain(&[1]);
    w.rw(1, &[data(0, 1, x, 0)]);
    let mut m = w.model();
    m.block_size = 3000;
    assert_eq!(plan(&m).unwrap_err(), ModelError::BlockSize(3000));
}

/// x and y equal, in files f and g; h also references y. Returns the world
/// and (x, y, h).
fn copies_and_a_third() -> (World, AllocId, AllocId, FileId) {
    let mut w = World::default();
    let x = w.alloc(&[1, 2], Some(2 * B), Kind::Complete);
    let y = w.plain(&[1, 2]);
    let f = w.rw(2, &[data(0, 2, x, 0)]);
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    let h = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    (w, x, y, h)
}

#[test]
fn malformed_file_is_dropped_and_pins_what_it_names() {
    type Break = fn(&mut clarified::plan::File);
    let malformations: [(Break, Option<usize>, &str); 4] = [
        (|f| f.extents[0].offset = 1, Some(0), "not block aligned"),
        (
            |f| f.extents[0].alloc = AllocId(99),
            Some(0),
            "no such allocation",
        ),
        (
            |f| f.extents.push(f.extents[0]),
            None,
            "overlapping extents",
        ),
        (|f| f.size = u64::MAX, None, "size too large"),
    ];
    for (break_it, extent, problem) in malformations {
        let (w, x, y, h) = copies_and_a_third();
        let mut m = w.model();
        break_it(&mut m.files[h.0]);
        let p = plan(&m).unwrap();
        assert_eq!(
            p.diagnostics,
            [Diagnostic::FileDropped {
                file: h,
                extent,
                problem
            }]
        );
        // y is named by a dropped file (or its census lists a reference the
        // model no longer has): kept. x still goes onto it.
        assert_eq!(retired(&p), [(0, x.0)], "{problem}");
        assert!(p.groups.iter().all(|g| g.retires != y));
    }
}

#[test]
fn malformed_run_is_dropped_and_others_still_count() {
    let (mut w, x, _, h) = copies_and_a_third();
    w.model.equal.push(clarified::plan::EqualRun {
        members: vec![],
        len: B,
    });
    w.model.equal.push(clarified::plan::EqualRun {
        members: vec![clarified::plan::FilePos { file: h, offset: 0 }; 2],
        len: B,
    });
    let p = plan(&w.model()).unwrap();
    assert_eq!(
        p.diagnostics,
        [
            Diagnostic::EqualDropped {
                index: 1,
                problem: "fewer than two members"
            },
            Diagnostic::EqualDropped {
                index: 2,
                problem: "repeated member"
            },
        ]
    );
    assert_eq!(retired(&p), [(0, x.0)]);
}

#[test]
fn zero_disk_bytes_pins_the_allocation() {
    let mut w = World::default();
    let x = w.plain(&[1]);
    let y = w.alloc(&[1], Some(0), Kind::Complete);
    let f = w.rw(1, &[data(0, 1, x, 0)]);
    let g = w.rw(1, &[data(0, 1, y, 0)]);
    w.whole(f, g);
    let p = plan(&w.model()).unwrap();
    assert_eq!(
        p.diagnostics,
        [Diagnostic::AllocationPinned {
            alloc: y,
            problem: "zero disk bytes"
        }]
    );
    assert_eq!(retired(&p), [(0, x.0)]);
}

#[test]
fn block_size_is_a_parameter() {
    // 64 KiB blocks: the 128 KiB allowance is 2 blocks, so a 4-block
    // footprint may take 1 + ceil(3 * 64 KiB / 128 KiB) = 3 pieces, not 4.
    for (pieces, planned) in [(3, true), (4, false)] {
        let bs = 64 * 1024;
        let mut w = World::with_block_size(bs);
        let xd = w.plain(&[1, 2, 3, 4]);
        let d = w.rw(4, &[data(0, 4, xd, 0)]);
        let src: Vec<_> = if pieces == 3 {
            vec![w.plain(&[1, 2]), w.plain(&[3]), w.plain(&[4])]
        } else {
            vec![w.plain(&[1]), w.plain(&[2]), w.plain(&[3]), w.plain(&[4])]
        };
        let mut at = 0;
        let exts: Vec<_> = src
            .iter()
            .map(|&a| {
                let n = w.content[a.0].len() as u64;
                at += n;
                data(at - n, n, a, 0)
            })
            .collect();
        let s = w.file(4 * bs, Role::SourceOnly, owner(0), &exts);
        w.whole(d, s);
        assert_eq!(
            retired(&check(&w)) == [(0, xd.0)],
            planned,
            "{pieces} pieces"
        );
    }
}

/// (allocation, obstacle) of each unretired allocation.
fn unretired(p: &Plan) -> Vec<(usize, Obstacle)> {
    p.unretired
        .iter()
        .map(|u| (u.alloc.0, u.obstacle))
        .collect()
}

#[test]
fn copies_shared_with_source_only_files_explain_why_nothing_is_planned() {
    // O1 and O2 are equal copies; source-only files (S1, S2) hold both
    // allocations, so neither can be retired.
    let mut w = World::default();
    let x = w.plain(&[1, 2]);
    let y = w.plain(&[1, 2]);
    let o1 = w.rw(2, &[data(0, 2, x, 0)]);
    let o2 = w.rw(2, &[data(0, 2, y, 0)]);
    let s1 = w.file(2 * B, Role::SourceOnly, owner(0), &[data(0, 2, x, 0)]);
    let s2 = w.file(2 * B, Role::SourceOnly, owner(0), &[data(0, 2, y, 0)]);
    w.class(&[o1, o2, s1, s2]);
    let p = check(&w);
    assert_eq!(retired(&p), []);
    assert_eq!(
        unretired(&p),
        [
            (x.0, Obstacle::SourceOnly { file: s1 }),
            (y.0, Obstacle::SourceOnly { file: s2 }),
        ]
    );
    assert_eq!(p.unretired[0].files, [o1, s1]);
    assert_eq!(p.unretired[0].logical_bytes, 4 * B);
}

#[test]
fn the_surviving_copy_and_unique_data_are_not_unretired() {
    // Three copies: two retired onto the third, which is their source.
    let mut w = World::default();
    let allocs: Vec<_> = (0..3).map(|_| w.plain(&[7, 8])).collect();
    let files: Vec<_> = (allocs.iter())
        .map(|&a| w.rw(2, &[data(0, 2, a, 0)]))
        .collect();
    w.class(&files);
    let unique = w.plain(&[9]);
    w.rw(1, &[data(0, 1, unique, 0)]);
    let p = check(&w);
    assert_eq!(p.groups.len(), 2);
    assert_eq!(unretired(&p), []);
}

#[test]
fn each_obstacle_is_reported() {
    // Prealloc in the same allocation. G's Y has no source but it.
    let mut w = World::default();
    let x = w.plain(&[1, 2, 0, 0]);
    let y = w.plain(&[1, 2]);
    let f = w.rw(4, &[data(0, 2, x, 0), prealloc(2, 2, x, 2)]);
    let g = w.rw(4, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    assert_eq!(
        unretired(&check(&w)),
        [
            (x.0, Obstacle::Prealloc { file: f }),
            (y.0, Obstacle::UnfitSource)
        ]
    );

    // Holes and prealloc are no source, nor copies worth reporting.
    let mut w = World::default();
    let x = w.plain(&[0]);
    let y = w.plain(&[0, 0]);
    let f = w.rw(2, &[prealloc(1, 1, x, 0)]);
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    w.whole(f, g);
    assert_eq!(unretired(&check(&w)), []);

    // Only part of Y has a copy.
    let mut w = World::default();
    let x = w.alloc(&[1], Some(B), Kind::Outside);
    let y = w.plain(&[1, 2]);
    let f = w.rw(1, &[data(0, 1, x, 0)]);
    let g = w.rw(2, &[data(0, 2, y, 0)]);
    w.equal(f, 0, g, 0, 1);
    let p = check(&w);
    assert_eq!(
        unretired(&p),
        [
            (x.0, Obstacle::Census(Shortfall::Outside)),
            (y.0, Obstacle::NoSource)
        ]
    );
    assert_eq!(p.unretired[1].duplicated_bytes, B);

    // Unknown census on both sides.
    let mut w = World::default();
    let x = w.alloc(&[1], Some(B), Kind::Unknown);
    let y = w.alloc(&[1], Some(B), Kind::Stale);
    let f = w.rw(1, &[data(0, 1, x, 0)]);
    let g = w.rw(1, &[data(0, 1, y, 0)]);
    w.whole(f, g);
    let p = check(&w);
    assert_eq!(
        unretired(&p),
        [
            (x.0, Obstacle::Census(Shortfall::Unknown)),
            (y.0, Obstacle::Census(Shortfall::Mismatch)),
        ]
    );
}

#[test]
fn fragmentation_bound_is_reported() {
    // As in unprivileged_fiemap_extents_stay_separate_pieces.
    let mut w = World::default();
    let fs = w.alloc(&[1, 0, 2, 0, 3], None, Kind::Unknown);
    let fd = w.alloc(&[1, 2, 3], None, Kind::Asserted);
    let s = w.file(
        3 * B,
        Role::SourceOnly,
        owner(0),
        &[data(0, 1, fs, 0), data(1, 1, fs, 2), data(2, 1, fs, 4)],
    );
    let d = w.rw(3, &[data(0, 3, fd, 0)]);
    w.whole(s, d);
    let p = check(&w);
    assert_eq!(
        unretired(&p),
        [
            (fs.0, Obstacle::SourceOnly { file: s }),
            (fd.0, Obstacle::Fragmentation)
        ]
    );
    assert_eq!(p.unretired[1].logical_bytes, 3 * B);
}

/// A class with a fragmented source-only member: the fragmentation bound
/// refuses it as a source, but the other members still pair with each other,
/// and one retires onto the other. The survivor's only other copy is the
/// fragmented one, so it is unretired for `Fragmentation`, which is not a
/// structural obstacle.
#[test]
fn a_fragmented_member_does_not_hide_a_retirement() {
    let mut w = World::default();
    let pieces: Vec<AllocId> = (0..4).map(|i| w.plain(&[i])).collect();
    let hub_extents: Vec<_> = (0..4).map(|i| data(i, 1, pieces[i as usize], 0)).collect();
    let hub = w.file(4 * B, Role::SourceOnly, owner(0), &hub_extents);
    let b_alloc = w.plain(&[0, 1, 2, 3]);
    let c_alloc = w.plain(&[0, 1, 2, 3]);
    let b = w.rw(4, &[data(0, 4, b_alloc, 0)]);
    let c = w.rw(4, &[data(0, 4, c_alloc, 0)]);
    w.class(&[hub, b, c]);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, c_alloc.0)], "{p:#?}");
    let u = p.unretired.iter().find(|u| u.alloc == b_alloc).unwrap();
    assert_eq!(u.obstacle, Obstacle::Fragmentation);
}

/// Identical files, one of them immutable (source-only), listed at `at`
/// among `n`: (world, the immutable file's allocation).
fn identical_with_one_immutable(n: usize, at: usize) -> (World, AllocId) {
    let mut w = World::default();
    let mut files = Vec::new();
    let mut immutable = None;
    for i in 0..n {
        let a = w.plain(&[3, 1, 4, 1]);
        let role = if i == at {
            Role::SourceOnly
        } else {
            Role::Both
        };
        files.push(w.file(4 * B, role, owner(0), &[data(0, 4, a, 0)]));
        if i == at {
            immutable = Some(a);
        }
    }
    w.class(&files);
    (w, immutable.unwrap())
}

#[test]
fn immutable_copy_is_the_keeper_wherever_it_is_walked() {
    // Were another copy chosen as the source, it would stay as well as the
    // immutable one: 2 of 3 retired, on every later run too.
    for at in 0..4 {
        let (w, immutable) = identical_with_one_immutable(4, at);
        let p = check(&w);
        assert_eq!(p.groups.len(), 3, "immutable at {at}: {p:#?}");
        assert!(
            p.groups
                .iter()
                .flat_map(|g| &g.actions)
                .all(|a| a.src_alloc == immutable)
        );
    }
}

#[test]
fn a_large_class_ends_up_with_the_copy_that_has_to_stay() {
    // More than 32 layouts: a sparse run. The immutable copy needn't be a hub at
    // first, but one round leaves few enough layouts to compare them all.
    for at in [0, 9, 39] {
        let (w, immutable) = identical_with_one_immutable(40, at);
        let p = plan(&w.model()).unwrap();
        crate::sim::simulate(&w, &p).unwrap();
        assert_eq!(p.groups.len(), 39, "immutable at {at}");
        assert_eq!(p.sparse_runs, 0);
        assert!(p.groups.iter().all(|g| g.retires != immutable));
    }
    // An immutable copy in 4 one-block pieces serves no one (a 4-block
    // destination accepts one more piece), so everything else goes onto one of
    // the contiguous ones.
    let (mut w, _) = identical_with_one_immutable(40, 39);
    let pieces: Vec<_> = [3, 1, 4, 1].iter().map(|&c| w.plain(&[c])).collect();
    w.model.files[39].extents = (0..4)
        .map(|i| clarified::plan::Extent {
            offset: i * B,
            len: B,
            kind: clarified::plan::ExtentKind::Data,
            alloc: pieces[i as usize],
            alloc_offset: 0,
        })
        .collect();
    let p = plan(&w.model()).unwrap();
    crate::sim::simulate(&w, &p).unwrap();
    assert_eq!(p.groups.len(), 38, "{p:#?}");
    let source = p.groups[0].actions[0].src_alloc;
    assert!(!pieces.contains(&source));
    assert!(
        p.groups
            .iter()
            .all(|g| g.actions.iter().all(|a| a.src_alloc == source))
    );
}

#[test]
fn reflinks_of_the_hub_still_get_a_source() {
    // One range in 33 reflinked copies (allocation `a`, which serves them all
    // and so is the best hub) and in 72 files that each hold it in their own
    // allocation followed by data of their own: one run of 105 members.
    // Copies of `a` can't take that hub as a source; the others, which share no
    // allocation with it, serve them, and `a` is retired.
    let mut w = World::default();
    let a = w.plain(&[5, 6]);
    let mut starts = Vec::new();
    for _ in 0..33 {
        starts.push((w.rw(2, &[data(0, 2, a, 0)]), 0));
    }
    for i in 0..72 {
        let own = w.plain(&[5, 6, 100 + i]);
        starts.push((w.rw(3, &[data(0, 3, own, 0)]), 0));
    }
    w.run(&starts, 2);
    let p = plan(&w.model()).unwrap();
    crate::sim::simulate(&w, &p).unwrap();
    assert_eq!(retired(&p), [(0, a.0)], "{:#?}", p.unretired);
    assert_eq!(p.groups[0].actions.len(), 33);
}

/// Source-only A references allocation X = [1, 2, 3]; source-only B0..B2
/// each reference one block of it; D holds its own copy. Three adjacent
/// runs, one per block, of A, D, the matching Bi and 14 independent
/// one-block source-only copies. Returns whether D's allocation is retired.
fn adjacent_runs_through_twins(a_first: bool) -> bool {
    let mut w = World::default();
    let x = w.plain(&[1, 2, 3]);
    let y = w.plain(&[1, 2, 3]);
    let src = |w: &mut World, blocks: u64, at: u64| {
        w.file(
            blocks * B,
            Role::SourceOnly,
            owner(0),
            &[data(0, blocks, x, at)],
        )
    };
    let (a, bs) = if a_first {
        let a = src(&mut w, 3, 0);
        (a, [0, 1, 2].map(|i| src(&mut w, 1, i)))
    } else {
        let bs = [0, 1, 2].map(|i| src(&mut w, 1, i));
        (src(&mut w, 3, 0), bs)
    };
    let d = w.rw(3, &[data(0, 3, y, 0)]);
    for i in 0..3u64 {
        let mut starts = vec![(a, i), (d, i), (bs[i as usize], 0)];
        for _ in 0..14 {
            let pad = w.plain(&[i as u32 + 1]);
            starts.push((
                w.file(B, Role::SourceOnly, owner(0), &[data(0, 1, pad, 0)]),
                0,
            ));
        }
        w.run(&starts, 1);
    }
    let p = plan(&w.model()).unwrap();
    crate::sim::simulate(&w, &p).unwrap();
    p.groups.iter().any(|g| g.retires == y)
}

#[test]
fn adjacent_runs_make_one_piece_whichever_twin_they_name() {
    // X's blocks are contiguous whether the runs' representative is A or
    // the Bi: one physical piece, which the fragmentation bound accepts.
    assert!(adjacent_runs_through_twins(true));
    assert!(adjacent_runs_through_twins(false));
}

#[test]
fn pieces_are_counted_physically_across_adjacent_references() {
    // D references X[0..2] then X[4..6]: one stretch of 4 blocks, in 2
    // pieces now. Source-only Y holds D's first block and Z the other three:
    // after the remap D is in 2 pieces (Y, then Z across the boundary
    // between D's references), which the bound allows.
    let mut w = World::default();
    let x = w.plain(&[1, 2, 9, 9, 3, 4]);
    let y = w.plain(&[1]);
    let z = w.plain(&[2, 3, 4]);
    let d = w.rw(4, &[data(0, 2, x, 0), data(2, 2, x, 4)]);
    let ys = w.file(B, Role::SourceOnly, owner(0), &[data(0, 1, y, 0)]);
    let zs = w.file(3 * B, Role::SourceOnly, owner(0), &[data(0, 3, z, 0)]);
    w.equal(d, 0, ys, 0, 1);
    w.equal(d, 1, zs, 0, 3);
    let p = check(&w);
    assert_eq!(retired(&p), [(0, x.0)], "{p:#?}");
}

#[test]
fn duplicated_bytes_count_only_what_has_a_copy() {
    // One block of X's four is equal to one of Y's three; nothing can be
    // retired, and each is reported with one block duplicated, not its size.
    let mut w = World::default();
    let x = w.plain(&[1, 2, 3, 4]);
    let y = w.plain(&[5, 6, 3]);
    let f = w.rw(4, &[data(0, 4, x, 0)]);
    let g = w.rw(3, &[data(0, 3, y, 0)]);
    w.equal(f, 2, g, 2, 1);
    let p = check(&w);
    assert_eq!(retired(&p), []);
    let dup: Vec<(usize, u64, u64)> = (p.unretired.iter())
        .map(|u| (u.alloc.0, u.logical_bytes, u.duplicated_bytes))
        .collect();
    assert_eq!(dup, [(x.0, 4 * B, B), (y.0, 3 * B, B)]);

    // Two references to the same blocks count them once.
    let mut w = World::default();
    let x = w.plain(&[1, 2]);
    let y = w.plain(&[1, 2]);
    let f = w.rw(2, &[data(0, 2, x, 0)]);
    let s = w.file(2 * B, Role::SourceOnly, owner(0), &[data(0, 2, x, 0)]);
    let g = w.file(2 * B, Role::SourceOnly, owner(0), &[data(0, 2, y, 0)]);
    w.class(&[f, s, g]);
    let p = check(&w);
    let x_record = p.unretired.iter().find(|u| u.alloc == x).unwrap();
    assert_eq!(
        (x_record.logical_bytes, x_record.duplicated_bytes),
        (4 * B, 2 * B)
    );
}

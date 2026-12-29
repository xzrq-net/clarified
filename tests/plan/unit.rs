//! Hand-written cases. Each runs through the simulator's checks and the fixed
//! point check (`sim::check`), then pins the expected outcome.

use clarified::plan::{
    AllocId, Diagnostic, FileId, ModelError, Obstacle, Plan, Role, Shortfall, plan,
};

use crate::sim::check;
use crate::world::{B, Kind, World, data, owner, prealloc};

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
fn a_file_does_not_hold_on_to_more_than_it_frees() {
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

    // As much unused as is freed will do.
    let mut w = World::default();
    let large = w.plain(&[1, 2, 3, 4]);
    let small = w.plain(&[1, 2]);
    let s = w.rw(4, &[data(0, 4, large, 0)]);
    let f = w.rw(2, &[data(0, 2, small, 0)]);
    w.equal(s, 0, f, 0, 2);
    assert_eq!(retired(&check(&w)), [(0, small.0)]);
}

#[test]
fn what_all_sources_waste_counts_together() {
    // Two blocks from two allocations, with two blocks unused in each. (Blocks
    // large enough that another piece is no obstacle.)
    let mut w = World::with_block_size(65536);
    let one = w.plain(&[1, 3, 4]);
    let two = w.plain(&[2, 5, 6]);
    let small = w.plain(&[1, 2]);
    let a = w.rw(3, &[data(0, 3, one, 0)]);
    let b = w.rw(3, &[data(0, 3, two, 0)]);
    let f = w.rw(2, &[data(0, 2, small, 0)]);
    w.equal(a, 0, f, 0, 1);
    w.equal(b, 0, f, 1, 1);
    let p = check(&w);
    assert_eq!(retired(&p), []);
    assert!(unretired(&p).contains(&(small.0, Obstacle::UnfitSource)));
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
    // can't be retired. Each snapshot but one gets a leaf of its own.
    let plan_with = |snapshots: usize| {
        let mut w = World::default(); // tree blocks as large as 4 data blocks
        let x = w.plain(&[1; 8]);
        let y = w.alloc(&[1; 8], Some(8 * B), Kind::Outside);
        let mut files = vec![w.rw(8, &[data(0, 8, y, 0)])];
        for _ in 0..=snapshots {
            let file = w.rw(8, &[data(0, 8, x, 0)]);
            w.model.files[file.0].inode = 1000;
            files.push(file);
        }
        w.class(&files);
        check(&w)
    };
    assert_eq!(retired(&plan_with(1)), [(0, 0)]);
    let p = plan_with(2);
    assert_eq!(retired(&p), []);
    assert_eq!(unretired(&p)[0], (0, Obstacle::Metadata));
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
fn read_only_snapshot_is_a_source_but_pins_what_it_holds() {
    // O and its read-only snapshot S share X. P is a copy with Y, paired
    // only with S. Y is retired onto the snapshot's data; X stays (S is
    // source-only).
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
fn rejection_suppresses_exactly_one_range_pairing() {
    // S and D are [a a]. The aligned pairing S[0..2) = D[0..2) was rejected;
    // the shifted pairings still work.
    let mut w = World::with_block_size(64 << 10); // two make an extent
    let xs = w.plain(&[1, 1]);
    let xd = w.plain(&[1, 1]);
    let s = w.rw(2, &[data(0, 2, xs, 0)]);
    let d = w.rw(2, &[data(0, 2, xd, 0)]);
    w.whole(s, d);
    w.equal(s, 1, d, 0, 1);
    w.equal(s, 0, d, 1, 1);
    w.reject(d, 0, s, 0, 2); // either direction
    let p = check(&w);
    assert_eq!(retired(&p), [(0, xd.0)]);
    assert_eq!(
        actions_in(&p, w.bs()),
        [(0, 1, 1, 0, 1, 0), (0, 0, 1, 1, 1, 0)]
    );
}

#[test]
fn rejection_moves_dedupe_to_another_source() {
    let mut w = World::with_block_size(64 << 10); // two make an extent
    let x1 = w.plain(&[1, 2]);
    let x2 = w.plain(&[1, 2]);
    let xd = w.plain(&[1, 2]);
    let s1 = w.rw(2, &[data(0, 2, x1, 0)]);
    let s2 = w.rw(2, &[data(0, 2, x2, 0)]);
    let d = w.rw(2, &[data(0, 2, xd, 0)]);
    w.whole(d, s1);
    w.whole(d, s2);
    w.reject(s1, 1, d, 1, 1);
    let p = check(&w);
    // S1 can't be retired: its second block has no source (S1-S2 isn't
    // paired, S1-D is rejected there). Retiring D would take its second block
    // from S2, splitting D into two pieces, so S2 is retired onto D instead,
    // for the same bytes.
    assert_eq!(retired(&p), [(0, x2.0)]);
    assert_eq!(actions_in(&p, w.bs()), [(2, 0, 1, 0, 2, xd.0)]);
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
fn malformed_rejection_suppresses_all_pairings_of_its_files() {
    type Break = fn(&mut clarified::plan::Pairing);
    let bad: [(Break, &str); 4] = [
        (|p| p.len = 3 * B, "past EOF"),
        (
            |p| p.len = B + 1,
            "unaligned length not ending at every EOF",
        ),
        (|p| p.a_offset = 1, "not block aligned"),
        (|p| p.len = 0, "empty"),
    ];
    for (break_it, problem) in bad {
        let (mut w, _, _, _) = copies_and_a_third();
        let mut r = w.pairing(FileId(0), 0, FileId(1), 0, 1);
        break_it(&mut r);
        w.model.rejected.push(r);
        let p = plan(&w.model()).unwrap();
        assert_eq!(
            p.diagnostics,
            [Diagnostic::RejectionWidened { index: 0, problem }]
        );
        assert_eq!(retired(&p), []);
    }
}

/// Nor does it matter which of two reflinks a malformed rejection names.
#[test]
fn malformed_rejection_suppresses_pairings_with_twins() {
    for named in [0, 1] {
        let mut w = World::default();
        let (x, y) = (w.plain(&[1, 2]), w.plain(&[1, 2]));
        let twins = [x, x].map(|x| w.file(2 * B, Role::SourceOnly, owner(0), &[data(0, 2, x, 0)]));
        let f = w.rw(2, &[data(0, 2, y, 0)]);
        w.class(&[twins[0], twins[1], f]);
        assert_eq!(retired(&plan(&w.model()).unwrap()), [(0, y.0)]);
        let mut r = w.pairing(twins[named], 0, f, 0, 1);
        r.a_offset = 1;
        w.model.rejected.push(r);
        assert_eq!(retired(&plan(&w.model()).unwrap()), [], "twin {named}");
    }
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
fn copies_shared_with_a_read_only_snapshot_explain_why_nothing_is_planned() {
    // O1 and O2 are equal copies; a read-only snapshot taken afterwards
    // holds both allocations (S1, S2), so neither can be retired.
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
fn large_class_hub_is_a_usable_copy_that_stays() {
    // More than 32 layouts: a sparse run. The hub is the immutable copy
    // wherever it is listed, unless it is too fragmented to be a source.
    for at in [0, 9, 39] {
        let (w, immutable) = identical_with_one_immutable(40, at);
        let p = plan(&w.model()).unwrap();
        crate::sim::simulate(&w, &p).unwrap();
        assert_eq!(p.groups.len(), 39, "immutable at {at}");
        assert!(p.groups.iter().all(|g| g.actions[0].src_alloc == immutable));
    }
    // An immutable copy in 4 one-block pieces: as a hub it would serve no one
    // (a 4-block destination accepts 2 pieces), so a contiguous copy is the
    // hub, and everything but the immutable copy goes onto that one.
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
    // Copies of `a` can't take the hub as a source; the second hub, which
    // shares no allocation with it, serves them, and `a` is retired.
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

#[test]
fn rejections_against_twins_are_carried_once() {
    // F0 and F1 reference the same allocation (twins), the other 32 files
    // their own; one run per block over all 34. A rejection between F2 and
    // F1 is carried over to F0, F1's twin and representative, in every run:
    // the work must stay linear in the runs.
    const RUNS: u64 = 28;
    let mut w = World::default();
    let content: Vec<u32> = (0..RUNS as u32).collect();
    let shared = w.plain(&content);
    let mut files = vec![
        w.rw(RUNS, &[data(0, RUNS, shared, 0)]),
        w.rw(RUNS, &[data(0, RUNS, shared, 0)]),
    ];
    for _ in 0..32 {
        let own = w.plain(&content);
        files.push(w.rw(RUNS, &[data(0, RUNS, own, 0)]));
    }
    for i in 0..RUNS {
        let starts: Vec<_> = files.iter().map(|&f| (f, i)).collect();
        w.run(&starts, 1);
    }
    w.reject(files[2], 0, files[1], 0, 1);
    let start = std::time::Instant::now();
    let p = plan(&w.model()).unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    crate::sim::simulate(&w, &p).unwrap();
}

#[test]
fn a_carried_rejection_does_not_cancel_another_run() {
    // T1 and T2 are twins. M was found different from T2, but another run
    // relates it to T1 alone: that holds whichever twin is listed first.
    for t1_first in [true, false] {
        let mut w = World::default();
        let shared = w.alloc(&[1], Some(B), Kind::Outside);
        let own = w.plain(&[1]);
        let twins = [0, 1].map(|_| w.rw(1, &[data(0, 1, shared, 0)]));
        let m = w.rw(1, &[data(0, 1, own, 0)]);
        let (t1, t2) = if t1_first {
            (twins[0], twins[1])
        } else {
            (twins[1], twins[0])
        };
        w.class(&[t1, t2, m]);
        w.reject(m, 0, t2, 0, 1);
        assert_eq!(retired(&plan(&w.model()).unwrap()), []);
        w.whole(t1, m);
        assert_eq!(retired(&plan(&w.model()).unwrap()), [(0, own.0)]);
    }
}

/// A and B share block 0 (allocation `s`); their block 1 holds 2 and 3. D's
/// block 0 is pinned; its block 1 (allocation `d1`) holds 2, confirmed equal
/// to A's, and found different from B's. Block 0 is one run of 18 members.
/// Returns the plan's retirements and (A's block-1 allocation, `d1`).
fn twins_outside_their_run(a_first: bool) -> (Vec<usize>, AllocId, AllocId) {
    let mut w = World::default();
    let s = w.plain(&[7]);
    let a1 = w.plain(&[2]);
    let b1 = w.plain(&[3]);
    let d0 = w.alloc(&[7], Some(B), Kind::Outside);
    let d1 = w.plain(&[2]);
    let make = |w: &mut World, own: AllocId| w.rw(2, &[data(0, 1, s, 0), data(1, 1, own, 0)]);
    let (a, b) = if a_first {
        let a = make(&mut w, a1);
        (a, make(&mut w, b1))
    } else {
        let b = make(&mut w, b1);
        (make(&mut w, a1), b)
    };
    let d = w.rw(2, &[data(0, 1, d0, 0), data(1, 1, d1, 0)]);
    let mut starts = vec![(a, 0), (b, 0), (d, 0)];
    for _ in 0..15 {
        let pad = w.plain(&[7]);
        starts.push((w.rw(1, &[data(0, 1, pad, 0)]), 0));
    }
    w.run(&starts, 1);
    w.equal(a, 1, d, 1, 1);
    w.reject(b, 1, d, 1, 1);
    let p = plan(&w.model()).unwrap();
    crate::sim::simulate(&w, &p).unwrap();
    let mut gone: Vec<usize> = p.groups.iter().map(|g| g.retires.0).collect();
    gone.sort();
    (gone, a1, d1)
}

#[test]
fn rejections_carry_only_within_the_run_that_makes_twins() {
    // B1 != D1 says nothing about A, B's twin only in block 0, in block 1.
    let (first, a1, d1) = twins_outside_their_run(true);
    let (second, ..) = twins_outside_their_run(false);
    assert_eq!(first, second);
    assert!(first.contains(&a1.0) || first.contains(&d1.0), "{first:?}");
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

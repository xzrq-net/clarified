//! Scale smoke tests: shapes that were quadratic before. Each must finish
//! well within a generous time bound even in a debug build, so a
//! regression to quadratic behavior (100x slower at these sizes) fails.

use std::time::{Duration, Instant};

use clarified::plan::{AllocId, Plan, plan};

use crate::world::{B, Kind, World, data};

/// Plans `w` and checks it finished within `limit`.
fn timed(w: &World, limit: Duration) -> Plan {
    let model = w.model();
    let start = Instant::now();
    let p = plan(&model).unwrap();
    let took = start.elapsed();
    eprintln!("planned in {took:?}");
    assert!(took < limit, "took {took:?}");
    p
}

#[test]
fn many_short_runs_into_one_file() {
    // D's block i, each its own allocation, equals S's block 2i: N runs at N
    // different alignments, all on D.
    const N: u64 = 40_000;
    let mut w = World::default();
    let content: Vec<u32> = (0..2 * N as u32).collect();
    // (Compressed, so that D isn't left with more of it than it frees.)
    let xs = w.alloc(&content, Some(B), Kind::Complete);
    let d_exts: Vec<_> = (0..N)
        .map(|i| data(i, 1, w.plain(&[2 * i as u32]), 0))
        .collect();
    let d = w.rw(N, &d_exts);
    let s = w.rw(2 * N, &[data(0, 2 * N, xs, 0)]);
    for i in 0..N {
        w.equal(d, i, s, 2 * i, 1);
    }
    let p = timed(&w, Duration::from_secs(5));
    assert_eq!(p.groups.len(), N as usize);
}

#[test]
fn one_allocation_reflinked_into_many_files() {
    // X is referenced by M files; Y holds the same block. X is bookended
    // (huge on disk), so it is the one retired: one group, M actions.
    const M: usize = 40_000;
    let mut w = World::default();
    let y = w.plain(&[7]);
    let x = w.alloc(&[7], Some(1 << 30), Kind::Complete);
    let mut files = vec![w.rw(1, &[data(0, 1, y, 0)])];
    files.extend((0..M).map(|_| w.rw(1, &[data(0, 1, x, 0)])));
    w.class(&files);
    let p = timed(&w, Duration::from_secs(5));
    assert_eq!(p.groups.len(), 1);
    assert_eq!(p.groups[0].retires, x);
    assert_eq!(p.groups[0].actions.len(), M);
}

#[test]
fn large_class_of_identical_files() {
    const N: usize = 40_000;
    let mut w = World::default();
    let files: Vec<_> = (0..N)
        .map(|_| {
            let a = w.plain(&[1, 2]);
            w.rw(2, &[data(0, 2, a, 0)])
        })
        .collect();
    w.class(&files);
    let p = timed(&w, Duration::from_secs(5));
    assert_eq!(p.groups.len(), N - 1);
    assert!(
        p.groups
            .iter()
            .all(|g| g.actions[0].src_alloc == AllocId(0))
    );
}

#[test]
fn preferred_short_sources_do_not_expand_long_alternatives() {
    // D's N blocks each have two sources: block i of U (one contiguous
    // allocation, but reached through N one-block files) and a one-block
    // source-only copy (an allocation that stays anyway, so preferred).
    // Expanding U's long continuation at every block would be quadratic.
    const N: u64 = 8192;
    let mut w = World::default();
    let content: Vec<u32> = (0..N as u32).collect();
    // D's allocation is bookended (twice its size on disk), so it is tried
    // first, while U could still be retired.
    let xd = w.alloc(
        &content,
        Some(2 * N * crate::world::B),
        crate::world::Kind::Complete,
    );
    let u = w.plain(&content);
    let d = w.rw(N, &[data(0, N, xd, 0)]);
    for i in 0..N {
        let through_u = w.rw(1, &[data(0, 1, u, i)]);
        let own = w.plain(&[i as u32]);
        let pinned = w.file(
            crate::world::B,
            clarified::plan::Role::SourceOnly,
            crate::world::owner(0),
            &[data(0, 1, own, 0)],
        );
        w.equal(d, i, through_u, 0, 1);
        w.equal(d, i, pinned, 0, 1);
    }
    timed(&w, Duration::from_secs(2));
}

#[test]
fn many_equally_good_sources_are_compared_in_linear_time() {
    // A two-block destination with M equally good (source-only) copies,
    // each supplied through two one-block files: every copy's continuation
    // is a lookup, not a scan of all 2M candidates at the next block.
    const M: u64 = 16384;
    let mut w = World::default();
    let xd = w.alloc(&[1, 2], Some(4 * crate::world::B), Kind::Complete);
    let d = w.rw(2, &[data(0, 2, xd, 0)]);
    for _ in 0..M {
        let copy = w.plain(&[1, 2]);
        for i in 0..2 {
            let f = w.file(
                crate::world::B,
                clarified::plan::Role::SourceOnly,
                crate::world::owner(0),
                &[data(0, 1, copy, i)],
            );
            w.equal(d, i, f, 0, 1);
        }
    }
    let p = timed(&w, Duration::from_secs(1));
    assert_eq!(p.groups.len(), 1);
}

#[test]
fn many_extents_with_a_common_source() {
    // D's written blocks, each its own allocation, equal every other block of
    // one that is mostly of no use to D, which has to be weighed for each.
    const N: u64 = 40_000;
    let mut w = World::default();
    let content: Vec<u32> = (0..2 * N as u32).collect();
    let xs = w.alloc(&content, Some(3 * N * B), Kind::Complete);
    let d_exts: Vec<_> = (0..N)
        .map(|i| data(2 * i, 1, w.plain(&[2 * i as u32]), 0))
        .collect();
    let d = w.rw(2 * N, &d_exts);
    let s = w.rw(2 * N, &[data(0, 2 * N, xs, 0)]);
    for i in 0..N {
        w.equal(d, 2 * i, s, 2 * i, 1);
    }
    let p = timed(&w, Duration::from_secs(1));
    assert!(p.groups.is_empty());
}

#[test]
fn many_reflinks_with_a_fragmented_source() {
    // What the fragmented copy is made of is worked out once, not per reflink.
    const M: usize = 2_000;
    const N: u64 = 10_000;
    let mut w = World::default();
    let content: Vec<u32> = (0..N as u32).collect();
    let (x, y) = (w.plain(&content), w.plain(&content));
    let shreds: Vec<_> = (0..N)
        .map(|i| data(i, 1, w.plain(&[i as u32]), 0))
        .collect();
    let mut files = vec![w.rw(N, &shreds), w.rw(N, &[data(0, N, y, 0)])];
    files.extend((0..M).map(|_| w.rw(N, &[data(0, N, x, 0)])));
    w.census[y.0] = Kind::Outside;
    w.class(&files);
    let p = timed(&w, Duration::from_secs(5));
    assert!(p.groups.iter().any(|g| g.retires == x));
}

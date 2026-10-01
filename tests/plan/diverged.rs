//! Diverged clones at realistic sizes: a 512 MiB copy in four 128 MiB
//! allocations, a fraction of whose blocks have since been rewritten (each
//! rewrite splits the copy's extent), against the original. Retiring the
//! copy's allocations must not be refused for fragmentation just because
//! the copy is already split: the remap adds at most the source's own
//! allocation boundaries.

use clarified::plan::{AllocId, plan};

use crate::world::{B, Ext, Kind, World, data};

const BLOCKS: u64 = 512 * 256; // 512 MiB of 4 KiB blocks
const COPY_EXTENT: u64 = 128 * 256;

#[derive(Clone, Copy, Debug)]
enum Original {
    /// 100, 128, 128, 128 and 28 MiB: boundaries never line up with the
    /// copy's.
    LargeExtents,
    /// 512 allocations of 1 MiB.
    MiB,
    /// Compressed: 128 KiB extents (32 KiB on disk).
    Compressed,
    /// 4 KiB allocations: a deliberately fragmented source.
    Blocks,
}

/// Bytes retired when the copy, with one block in `per` rewritten (spread
/// irregularly, except regularly for one in three), is planned against the
/// original. Also returns the copy's allocations.
fn diverged(per: u64, original: Original) -> (u64, Vec<AllocId>) {
    let mut w = World::default();
    let content: Vec<u32> = (0..BLOCKS as u32).collect();
    let original_sizes: Vec<u64> = match original {
        Original::LargeExtents => [100, 128, 128, 128, 28].iter().map(|m| m * 256).collect(),
        Original::MiB => vec![256; 512],
        Original::Compressed => vec![32; 4096],
        Original::Blocks => vec![1; BLOCKS as usize],
    };
    let mut exts: Vec<Ext> = Vec::new();
    let mut at = 0;
    for len in original_sizes {
        let disk = match original {
            Original::Compressed => len / 4,
            _ => len,
        };
        let blocks = &content[at as usize..(at + len) as usize];
        let a = w.alloc(blocks, Some(disk * B), Kind::Complete);
        exts.push(data(at, len, a, 0));
        at += len;
    }
    let orig = w.rw(BLOCKS, &exts);
    // Rewritten blocks: one per `per`, at an irregular offset within each.
    let rewritten: Vec<u64> = (0..BLOCKS / per)
        // (One in three: always the third, so every stretch is two blocks.)
        .map(|i| i * per + if per == 3 { 2 } else { (i * 7919 + 13) % per })
        .collect();
    let copy_allocs: Vec<AllocId> = (0..BLOCKS / COPY_EXTENT)
        .map(|k| {
            let from = (k * COPY_EXTENT) as usize;
            w.plain(&content[from..from + COPY_EXTENT as usize])
        })
        .collect();
    let mut exts: Vec<Ext> = Vec::new();
    let mut stretches = Vec::new();
    let mut start = 0;
    let add_stretch = |exts: &mut Vec<Ext>, s: u64, e: u64| {
        // Split at the copy's allocation boundaries.
        let mut b = s;
        while b < e {
            let k = b / COPY_EXTENT;
            let end = e.min((k + 1) * COPY_EXTENT);
            exts.push(data(
                b,
                end - b,
                copy_allocs[k as usize],
                b - k * COPY_EXTENT,
            ));
            b = end;
        }
    };
    for (j, &r) in rewritten.iter().enumerate() {
        if start < r {
            add_stretch(&mut exts, start, r);
            stretches.push((start, r));
        }
        let new = w.plain(&[1_000_000 + j as u32]);
        exts.push(data(r, 1, new, 0));
        start = r + 1;
    }
    if start < BLOCKS {
        add_stretch(&mut exts, start, BLOCKS);
        stretches.push((start, BLOCKS));
    }
    let copy = w.rw(BLOCKS, &exts);
    // The equal runs a scan bridging the rewritten gaps finds.
    for (s, e) in stretches {
        w.equal(copy, s, orig, s, e - s);
    }
    let p = plan(&w.model()).unwrap();
    let retired = (p.groups.iter())
        .filter(|g| copy_allocs.contains(&g.retires))
        .map(|g| g.retired_bytes.unwrap())
        .sum();
    (retired, copy_allocs)
}

/// One block in `per` rewritten: 0.1% to 10%.
const DIVERGENCE: [(u64, &str); 7] = [
    (1000, "0.1%"),
    (100, "1%"),
    (50, "2%"),
    (33, "3%"),
    (25, "4%"),
    (20, "5%"),
    (10, "10%"),
];

#[test]
fn diverged_copies_retire_whatever_the_divergence() {
    let mut table = String::new();
    let mut ok = true;
    for original in [Original::LargeExtents, Original::MiB, Original::Compressed] {
        for (per, label) in DIVERGENCE {
            let (retired, copy) = diverged(per, original);
            let all = copy.len() as u64 * COPY_EXTENT * B;
            table += &format!("{original:?} {label}: {} MiB\n", retired >> 20);
            ok &= retired == all;
        }
    }
    eprintln!("{table}");
    assert!(ok, "{table}");
}

#[test]
fn a_diverged_copy_is_not_retired_onto_a_fragmented_source() {
    // The original in 4 KiB allocations: every stretch of the copy would
    // become one piece per block. With one block in three rewritten, each
    // stretch is only two blocks, which the per-stretch rule allows to
    // become two pieces; the file as a whole would grow by half.
    for (per, label) in [(1000, "0.1%"), (10, "10%"), (3, "33%")] {
        let (retired, _) = diverged(per, Original::Blocks);
        assert_eq!(retired, 0, "{label}");
    }
}

//! Rule 3's fragmentation bound, kept apart so it can be tuned against
//! realistic layouts.
//!
//! The unit is a *stretch* of the destination: a run of adjacent file blocks
//! that all reference the allocation being retired (one or more segments).
//! A *piece* is a run of the file that references consecutive bytes of one
//! allocation, however many source files the actions making it read from.
//!
//! The bound has two parts, both of which must hold for every destination
//! file of a group:
//!
//! 1. Per stretch: after the remap, it is in no more pieces than the larger
//!    of the pieces it is in now (dedupe never makes it more fragmented than
//!    it is) and the most 128 KiB extents a range of its length can touch at
//!    the worst alignment (what an ordinary compressed copy needs, so
//!    compressed sources are never penalized).
//! 2. Per file: summed over its stretches, the pieces it gains are at most
//!    one per 128 KiB of the stretches' total length.
//!
//! Part 1 judges stretches separately, so a file that is already split (a
//! clone whose blocks were partly rewritten: thousands of short stretches)
//! is limited by how much each stretch grows, not by its total piece count:
//! every source allocation boundary inside a stretch costs one piece, which
//! a stretch of two blocks or more can afford. Part 2 stops that from adding
//! up: two-block stretches remapped onto a source in 4 KiB allocations would
//! each gain a piece (the file would grow by half), while a source in
//! allocations of 128 KiB or more adds about one boundary per 128 KiB of
//! the stretches. (Stretches aligned adversarially to straddle the extent
//! boundaries of a 128 KiB-extent source can still be refused: a missed
//! opportunity, never a wrong action.) So a deliberately fragmented source
//! is refused, and the planner prefers
//! sources needing the fewest pieces, so a contiguous copy wins whenever one
//! exists.

/// The largest extent btrfs writes compressed data in.
const COMPRESSED_EXTENT: u64 = 128 * 1024;

/// Whether a destination stretch of `footprint_blocks` blocks, now in
/// `dest_pieces` pieces, may end up in `source_pieces` pieces.
pub(super) fn acceptable(
    block_size: u64,
    footprint_blocks: u64,
    dest_pieces: usize,
    source_pieces: usize,
) -> bool {
    debug_assert!(footprint_blocks > 0);
    let footprint = footprint_blocks * block_size;
    // A range of L bytes touches at most 1 + ceil((L - block) / C) extents of
    // C bytes: one block in the first, then one more per C bytes started.
    let compressed_like = 1 + (footprint - block_size).div_ceil(COMPRESSED_EXTENT);
    let allowed = u64::try_from(dest_pieces)
        .unwrap_or(u64::MAX)
        .max(compressed_like);
    u64::try_from(source_pieces).unwrap_or(u64::MAX) <= allowed
}

/// Whether a destination file whose stretches in a group total
/// `footprint_blocks` blocks may end up in `growth` more pieces than now,
/// summed over the stretches: at most one per 128 KiB of the footprint (an
/// ordinary compressed copy's density of extent boundaries).
pub(super) fn growth_acceptable(block_size: u64, footprint_blocks: u64, growth: u64) -> bool {
    let footprint = footprint_blocks * block_size;
    growth <= footprint.div_ceil(COMPRESSED_EXTENT)
}

#[cfg(test)]
mod tests {
    use super::acceptable;

    const B: u64 = 4096;

    #[test]
    fn compressed_sources_pass_at_any_alignment() {
        // 128 KiB = 32 blocks: up to 2 pieces when misaligned.
        assert!(acceptable(B, 32, 1, 2));
        assert!(!acceptable(B, 32, 1, 3));
        // 1 MiB: 8 extents, 9 when misaligned.
        assert!(acceptable(B, 256, 1, 9));
        assert!(!acceptable(B, 256, 1, 10));
        // One block is one piece.
        assert!(acceptable(B, 1, 1, 1));
        assert!(!acceptable(B, 1, 1, 2));
    }

    #[test]
    fn never_worse_than_now() {
        assert!(acceptable(B, 256, 100, 100));
        assert!(!acceptable(B, 256, 100, 101));
    }
}

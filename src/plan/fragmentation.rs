//! Rule 3's fragmentation bound, kept apart so it can be tuned in M4 against
//! realistic layouts.
//!
//! The bound: a destination file's footprint in a group may be redirected
//! onto no more contiguous source pieces than the larger of
//!
//! - the pieces it is in now (dedupe never makes it more fragmented than it
//!   is), and
//! - the most 128 KiB extents a range of that length can touch, at the worst
//!   alignment: what an ordinary compressed copy needs, so compressed sources
//!   are never penalized.
//!
//! It is conservative: a 1 MiB footprint in one piece accepts at most 9
//! source pieces. When the bound refuses even the fewest-pieces sources, the
//! allocation is not retired; the fragmented copy is then usually retired
//! onto the contiguous one instead.
//!
//! A "piece" is a run of the file that references consecutive bytes of one
//! allocation. Source pieces are counted as the planner chose them, so two
//! physically contiguous pieces taken from different files count twice: an
//! overcount, which errs on the conservative side.

/// The largest extent btrfs writes compressed data in.
const COMPRESSED_EXTENT: u64 = 128 * 1024;

/// Whether a destination footprint of `footprint_blocks` blocks, now in
/// `dest_pieces` pieces, may be redirected onto `source_pieces` pieces.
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

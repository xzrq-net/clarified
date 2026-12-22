//! Rule 3's fragmentation bound: how many more pieces a retirement may leave
//! a destination file in.
//!
//! A *piece* is a run of the file that references consecutive bytes of one
//! allocation, however many source files the actions making it read from.

/// The largest extent btrfs writes compressed data in.
const COMPRESSED_EXTENT: u64 = 128 * 1024;

/// Whether the blocks of one file that reference the allocation being
/// retired, `footprint_blocks` in `now` pieces, may end up in `after` pieces:
/// at most twice as many, or one more per 128 KiB, whichever allows more.
///
/// So a contiguous copy may take on the boundaries an ordinary compressed
/// copy would have, a file that is already fragmented may get somewhat more
/// so, and neither can be remapped onto a source shredded into small
/// allocations.
pub(super) fn acceptable(block_size: u64, footprint_blocks: u64, now: usize, after: usize) -> bool {
    let footprint = footprint_blocks * block_size;
    let per_extent = usize::try_from(footprint.div_ceil(COMPRESSED_EXTENT)).unwrap_or(usize::MAX);
    after <= now.saturating_add(now.max(per_extent))
}

#[cfg(test)]
mod tests {
    use super::acceptable;

    const B: u64 = 4096;

    #[test]
    fn compressed_sources_pass_at_any_alignment() {
        // 1 MiB: eight 128 KiB extents, nine when misaligned.
        assert!(acceptable(B, 256, 1, 9));
        assert!(!acceptable(B, 256, 1, 10));
        // Up to 128 KiB: two when misaligned.
        assert!(acceptable(B, 32, 1, 2));
        assert!(!acceptable(B, 32, 1, 3));
    }

    #[test]
    fn a_fragmented_file_gets_at_most_twice_as_fragmented() {
        assert!(acceptable(B, 256, 100, 200));
        assert!(!acceptable(B, 256, 100, 201));
    }
}

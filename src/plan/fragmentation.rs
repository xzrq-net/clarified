//! Rule 3's fragmentation bound: how many more pieces a retirement may leave
//! a destination file in.
//!
//! A *piece* is a run of the file that references consecutive bytes of one
//! allocation, however many source files the actions making it read from.

/// The largest extent btrfs writes compressed data in.
pub(super) const COMPRESSED_EXTENT: u64 = 128 * 1024;

/// Whether the blocks of one file that reference the allocation being
/// retired, `footprint_blocks` in `now` pieces, may end up in `after` pieces:
/// at most one more per 128 KiB.
///
/// So a contiguous copy may take on the boundaries an ordinary compressed
/// copy would have, and nothing is remapped onto a source shredded into small
/// allocations: a few KiB aren't worth a piece more.
pub(super) fn acceptable(block_size: u64, footprint_blocks: u64, now: usize, after: usize) -> bool {
    let added = footprint_blocks * block_size / COMPRESSED_EXTENT;
    after <= now.saturating_add(usize::try_from(added).unwrap_or(usize::MAX))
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
        // 128 KiB: two when misaligned.
        assert!(acceptable(B, 32, 1, 2));
        assert!(!acceptable(B, 32, 1, 3));
    }

    #[test]
    fn less_than_an_extent_gets_no_piece_more() {
        assert!(acceptable(B, 31, 1, 1));
        assert!(!acceptable(B, 31, 1, 2));
    }

    #[test]
    fn a_fragmented_file_gets_no_more_than_others() {
        assert!(acceptable(B, 256, 100, 108));
        assert!(!acceptable(B, 256, 100, 109));
        assert!(acceptable(B, 256, 100, 1));
    }
}

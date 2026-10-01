//! The hashes of a file's blocks that can only be hashed by reading them:
//! compressed and `NODATASUM` data, blocks whose stored csum came back as
//! zeros, and the partial EOF block. Kept per file so that, while its
//! content marker holds, neither extension lookups in the same run nor a
//! later run (through the cache) read them again. Hints, like every cached
//! value: a wrong one can only nominate a wrong class, which confirmation
//! (by reading) rejects.

use crate::csum::Checksum;

/// Native csums by block index, compactly: sorted, disjoint runs of
/// consecutive blocks, and their csums back to back. Built in block order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockHashes {
    /// `(first block, count)`, sorted and disjoint, counts nonzero.
    spans: Vec<(u64, u64)>,
    /// `width` bytes per block of the spans, in order.
    csums: Vec<u8>,
    /// Per span, the blocks of the spans before it.
    before: Vec<u64>,
    /// Bytes per csum (4, 8 or 32); 0 while empty.
    width: u8,
}

impl BlockHashes {
    /// From stored parts, if they are consistent: spans sorted, disjoint
    /// and nonempty, a supported width, and one csum per block.
    pub fn from_parts(spans: Vec<(u64, u64)>, csums: Vec<u8>, width: u8) -> Option<BlockHashes> {
        let sorted = spans
            .windows(2)
            .all(|w| w[0].0.saturating_add(w[0].1) <= w[1].0);
        let nonempty = spans
            .iter()
            .all(|&(start, count)| count != 0 && start.checked_add(count).is_some());
        let blocks: u128 = spans.iter().map(|&(_, count)| u128::from(count)).sum();
        let fits = blocks * u128::from(width) == csums.len() as u128;
        let width_ok = matches!(width, 4 | 8 | 32) || (width == 0 && spans.is_empty());
        if !(sorted && nonempty && fits && width_ok) {
            return None;
        }
        // Validated: the counts sum to at most the csums' length.
        let mut before = Vec::with_capacity(spans.len());
        let mut total = 0;
        for &(_, count) in &spans {
            before.push(total);
            total += count;
        }
        Some(BlockHashes {
            spans,
            csums,
            width,
            before,
        })
    }

    pub fn spans(&self) -> &[(u64, u64)] {
        &self.spans
    }

    pub fn csums(&self) -> &[u8] {
        &self.csums
    }

    pub fn width(&self) -> u8 {
        self.width
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Bytes allocated (spans, their index and csums, with spare capacity),
    /// for budgets.
    pub fn bytes(&self) -> usize {
        self.spans.capacity() * 16 + self.before.capacity() * 8 + self.csums.capacity()
    }

    /// The csum of `block`, if held.
    pub fn get(&self, block: u64) -> Option<Checksum> {
        let i = self
            .spans
            .partition_point(|&(start, count)| start + count <= block);
        let &(start, count) = self.spans.get(i)?;
        if block < start || block >= start + count {
            return None;
        }
        let width = usize::from(self.width);
        let at = (self.before[i] + (block - start)) as usize * width;
        Some(Checksum::from_stored(&self.csums[at..at + width]))
    }

    /// Appends `block`'s csum. Blocks must come in increasing order (a
    /// block already held, or an earlier one, is ignored), all of one width.
    pub fn push(&mut self, block: u64, csum: Checksum) {
        let bytes = csum.as_bytes();
        if self.width == 0 {
            self.width = bytes.len() as u8;
        }
        debug_assert_eq!(usize::from(self.width), bytes.len());
        match self.spans.last_mut() {
            Some((start, count)) if block < *start + *count => return,
            Some((start, count)) if block == *start + *count => *count += 1,
            _ => {
                self.before
                    .push((self.csums.len() / usize::from(self.width)) as u64);
                self.spans.push((block, 1));
            }
        }
        self.csums.extend_from_slice(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_index_csums_and_reject_inconsistent_parts() {
        let csum = |n: u8| Checksum::from_stored(&[n; 4]);
        let mut hashes = BlockHashes::default();
        for block in [3, 4, 5, 9, 4, 10] {
            hashes.push(block, csum(block as u8));
        }
        assert_eq!(hashes.spans(), [(3, 3), (9, 2)]);
        assert_eq!(hashes.get(4), Some(csum(4)));
        assert_eq!(hashes.get(10), Some(csum(10)));
        assert_eq!(
            (hashes.get(2), hashes.get(6), hashes.get(11)),
            (None, None, None)
        );
        let rebuilt = BlockHashes::from_parts(
            hashes.spans().to_vec(),
            hashes.csums().to_vec(),
            hashes.width(),
        );
        assert_eq!(rebuilt.as_ref(), Some(&hashes));
        for (spans, csums, width) in [
            (vec![(3, 3), (5, 1)], vec![0; 16], 4), // overlapping
            (vec![(3, 0)], vec![], 4),              // empty span
            (vec![(3, 3)], vec![0; 11], 4),         // short csums
            (vec![(3, 3)], vec![0; 18], 6),         // unsupported width
            (vec![(u64::MAX, 2)], vec![0; 8], 4),   // overflowing
        ] {
            assert!(BlockHashes::from_parts(spans, csums, width).is_none());
        }
        assert_eq!(
            BlockHashes::from_parts(vec![], vec![], 0),
            Some(BlockHashes::default())
        );
    }
}

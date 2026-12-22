use super::InvalidInput;
use crate::csum::Checksum;

/// Memory per entry (`max_entries` is enforced): an indexed block, at 32
/// bytes, and its two links, at 24 each. ([`Sampler`](super::Sampler) takes up
/// to 100 per block it samples, for one file.)
pub const BYTES_PER_ENTRY: usize = 80;

/// Entries that a range kept counts as: about 120 bytes while its links are
/// still there, or while classes are closed.
pub(super) const ENTRIES_PER_RANGE: usize = 2;

/// Which block hashes are sampled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SamplingPolicy {
    modulus: u64,
}

impl SamplingPolicy {
    /// Powers of two give an exact 1/M selection fraction in the uniform
    /// sample-hash model, without modulo bias. M=1 selects every data hash.
    pub fn new(modulus: u64) -> Result<Self, InvalidInput> {
        if !modulus.is_power_of_two() {
            return Err(InvalidInput("sampling modulus must be a power of two"));
        }
        Ok(Self { modulus })
    }

    /// The finest policy at which a sample of `blocks` blocks fills at most
    /// half of `max_entries`: the ranges found share the memory.
    pub fn fitting(blocks: u64, max_entries: usize) -> Self {
        let modulus = blocks.saturating_mul(2).div_ceil(max_entries.max(1) as u64);
        Self {
            modulus: modulus.checked_next_power_of_two().unwrap_or(1 << 63),
        }
    }

    pub fn modulus(self) -> u64 {
        self.modulus
    }

    /// One decision per native checksum, independent of file and offset, block
    /// length, order and process. The caller excludes zero and unwritten blocks
    /// before calling this.
    pub fn samples(self, hash: Checksum) -> bool {
        mix(first_bytes(hash)) & (self.modulus - 1) == 0
    }

    /// The most blocks sampled of a file of `blocks` blocks: several times
    /// what the sample comes to, unless checksums were made up to be in it. So
    /// no one file can fill the index.
    pub(super) fn most_of(self, blocks: u64) -> u64 {
        (blocks / self.modulus).saturating_mul(4).saturating_add(64)
    }
}

/// The checksum, or its first 8 bytes if it is longer.
pub(super) fn first_bytes(hash: Checksum) -> u64 {
    let mut bytes = [0; 8];
    let len = hash.as_bytes().len().min(8);
    bytes[..len].copy_from_slice(&hash.as_bytes()[..len]);
    u64::from_le_bytes(bytes)
}

/// SplitMix64: a bijection whose low bits depend on all of `x`. (A CRC's own
/// low bits depend on the data linearly: blocks that differ in a pattern would
/// be sampled in one.)
fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

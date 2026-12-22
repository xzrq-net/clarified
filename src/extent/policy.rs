use super::InvalidInput;
use crate::csum::Checksum;

/// Memory per entry (`max_entries` is enforced): an indexed block, at 32
/// bytes, and its two links, at 24 each. Before there are links, counting
/// repeats in a file (`Stream::seen`) can take 100 per block of that file: more
/// than this in all only if one file fills most of the index.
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
        let half = (max_entries as u64 / 2).max(1);
        let modulus = blocks.div_ceil(half).max(1);
        Self {
            modulus: modulus.checked_next_power_of_two().unwrap_or(1 << 63),
        }
    }

    pub fn modulus(self) -> u64 {
        self.modulus
    }

    /// One decision per native checksum, independent of file/offset, block
    /// length, visit order, platform HashMap seeds, and process randomness.
    /// The caller excludes zero/unwritten blocks before calling this.
    pub fn samples(self, hash: Checksum) -> bool {
        let mut sample = blake3::Hasher::new_derive_key("clarified extent sample");
        sample.update(hash.as_bytes());
        let digest = sample.finalize();
        let value = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap());
        value & (self.modulus - 1) == 0
    }

    /// Ideal chance of a sampled hash: 1 - (1 - 1/M)^d, where d is the
    /// number of DISTINCT nonzero native checksums in a run, not its number
    /// of blocks. Assumes independent uniform sample-hash decisions; what
    /// else can be missed is in the [module docs](super).
    pub fn ideal_hit_probability(self, distinct_hashes: u64) -> f64 {
        if distinct_hashes == 0 {
            return 0.0;
        }
        if self.modulus == 1 {
            return 1.0;
        }
        let log_miss = (-1.0 / self.modulus as f64).ln_1p();
        (-(log_miss * distinct_hashes as f64).exp_m1()).clamp(0.0, 1.0)
    }
}

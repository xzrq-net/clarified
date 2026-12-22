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

/// Which block hashes are sampled. Kept unchanged between runs (P5).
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexBudget {
    pub policy: SamplingPolicy,
    pub max_entries: usize,
}

impl IndexBudget {
    /// The smallest power-of-two M with which a sample of `blocks` blocks is
    /// expected to fill at most half the budget. The caller knows the blocks
    /// used on disk, and more may be indexed: compressed files are matched by
    /// their logical blocks, and copies that differ a little (snapshots of a
    /// file being changed) each in full.
    ///
    /// Use only when creating a policy. On later runs keep the cached policy
    /// and set `Options::max_entries` from the available budget instead.
    pub fn new(blocks: u64, bytes: usize) -> Result<Self, InvalidInput> {
        let max_entries = bytes / BYTES_PER_ENTRY;
        if max_entries < 2 {
            return Err(InvalidInput("budget cannot hold one indexed occurrence"));
        }
        let needed = (2 * u128::from(blocks))
            .div_ceil(max_entries as u128)
            .max(1);
        let modulus = needed.next_power_of_two();
        let modulus = u64::try_from(modulus)
            .map_err(|_| InvalidInput("budget requires an unrepresentable sampling modulus"))?;
        Ok(Self {
            policy: SamplingPolicy::new(modulus)?,
            max_entries,
        })
    }
}

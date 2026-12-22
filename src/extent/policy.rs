use serde::{Deserialize, Serialize};

use super::InvalidInput;
use crate::csum::Checksum;

/// Memory to plan for per entry: an estimate, not a limit (`max_entries` is
/// enforced). An indexed block takes 32 bytes and its two links 24 each, a
/// range kept about 100 while classes are closed; growing vectors take up to
/// three times that for a moment, but not all at once.
pub const BYTES_PER_ENTRY: usize = 256;

/// Which block hashes are sampled. Persist it unchanged between runs (P5).
/// The version covers all of `extent`'s rules, not only the sample: a policy
/// of another version is refused, not reinterpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PolicyValue", into = "PolicyValue")]
pub struct SamplingPolicy {
    modulus: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyValue {
    version: u32,
    modulus: u64,
}

impl TryFrom<PolicyValue> for SamplingPolicy {
    type Error = InvalidInput;

    fn try_from(value: PolicyValue) -> Result<Self, Self::Error> {
        if value.version != SamplingPolicy::VERSION {
            return Err(InvalidInput("unknown sampling policy version"));
        }
        Self::new(value.modulus)
    }
}

impl From<SamplingPolicy> for PolicyValue {
    fn from(value: SamplingPolicy) -> Self {
        Self {
            version: SamplingPolicy::VERSION,
            modulus: value.modulus,
        }
    }
}

impl SamplingPolicy {
    /// The algorithm version this build implements (the only one it accepts).
    /// Persisted with the modulus; a pinned policy of another version is not
    /// this algorithm, whatever its modulus.
    pub const VERSION: u32 = 7;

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
        let mut sample = blake3::Hasher::new_derive_key("clarified extent sample v4");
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
    /// expected to fill at most half the budget: M is pinned, and the
    /// filesystem may grow.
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

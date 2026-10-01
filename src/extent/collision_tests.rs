//! Real CRC32C collisions, with byte-based confirmation independent of csums.
use super::*;
use crate::{csum, sys::CsumType};
use std::collections::BTreeSet;

const BLOCK: usize = 4096;
const BLOCKS: usize = 64;
const REAL_SEED: usize = 17;
const COLLIDING_SEED: usize = 31;

fn checksum(bytes: &[u8]) -> Checksum {
    csum::compute(CsumType::Crc32c, bytes).unwrap()
}

fn generated(tag: u64) -> Vec<u8> {
    let mut bytes = vec![0; BLOCK];
    blake3::Hasher::new()
        .update(&tag.to_le_bytes())
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

/// Solve the 32-bit linear effect of toggling the block's last four bytes.
/// Each basis entry carries both its CRC difference and the input-bit mask
/// that produces it. CRC's initial/final XORs cancel in these differences.
fn collide(mut bytes: Vec<u8>, target: Checksum) -> Vec<u8> {
    let crc = |bytes: &[u8]| u32::from_le_bytes(checksum(bytes).as_bytes().try_into().unwrap());
    let original = crc(&bytes);
    let mut basis = [(0u32, 0u32); 32];
    for bit in 0..32 {
        let at = BLOCK - 4 + bit / 8;
        bytes[at] ^= 1 << (bit % 8);
        let mut value = crc(&bytes) ^ original;
        bytes[at] ^= 1 << (bit % 8);
        let mut mask = 1 << bit;
        while value != 0 {
            let pivot = value.ilog2() as usize;
            if basis[pivot].0 == 0 {
                basis[pivot] = (value, mask);
                break;
            }
            value ^= basis[pivot].0;
            mask ^= basis[pivot].1;
        }
    }
    assert!(basis.iter().all(|&(value, _)| value != 0));
    let mut remaining = u32::from_le_bytes(target.as_bytes().try_into().unwrap()) ^ original;
    let mut patch = 0u32;
    while remaining != 0 {
        let (value, mask) = basis[remaining.ilog2() as usize];
        remaining ^= value;
        patch ^= mask;
    }
    for (byte, patch) in bytes[BLOCK - 4..].iter_mut().zip(patch.to_le_bytes()) {
        *byte ^= patch;
    }
    assert_eq!(checksum(&bytes), target);
    bytes
}

struct Bytes {
    files: [Vec<u8>; 3],
    reads: u128,
}
impl BlockSource for Bytes {
    type Error = ();
    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<()>> {
        for block in self.files[file.id.0].as_chunks::<BLOCK>().0 {
            each(HashSpan {
                hash: BlockHash::Data(checksum(block)),
                blocks: 1,
            });
        }
        Ok(())
    }
    fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
        self.reads += 1;
        let start = index as usize * BLOCK;
        Ok(BlockHash::Data(checksum(
            &self.files[file.0][start..start + BLOCK],
        )))
    }
}
impl Bytes {
    fn confirm(&self, candidate: Candidate) -> Option<Confirmed> {
        confirm(candidate, |member, len| {
            let start = member.offset as usize;
            let bytes = &self.files[member.file.0][start..start + len as usize];
            Ok::<_, ()>(*blake3::keyed_hash(&[0x37; 32], bytes).as_bytes())
        })
        .unwrap()
    }
    fn find(&mut self, files: &[FileInfo], options: Options) -> (Vec<Candidate>, Coverage) {
        self.reads = 0;
        let mut candidates = Vec::new();
        let coverage = find(files, options, self, |c| candidates.push(c)).unwrap();
        assert_eq!(coverage.counts.neighbor_lookups, self.reads);
        assert!(self.reads <= 8 * coverage.counts.written_blocks);
        (candidates, coverage)
    }
}

#[test]
fn an_unrelated_crc32c_collision_does_not_make_a_real_pair_uncertain() {
    let sampled = SamplingPolicy::new(64).unwrap();
    let real_block = (0..)
        .map(generated)
        .find(|bytes| sampled.samples(checksum(bytes)))
        .unwrap();
    let target = checksum(&real_block);
    let mut seen = BTreeSet::from([target.as_bytes().to_vec()]);
    // At M=64 the colliding bucket is the ONLY bucket. No other sampled seed
    // can rescue the real pair, whichever file wins the hub or predecessor.
    let mut unrelated = (1000..).map(generated).filter(|bytes| {
        let sum = checksum(bytes);
        !sampled.samples(sum) && seen.insert(sum.as_bytes().to_vec())
    });
    let mut real: Vec<_> = unrelated.by_ref().take(BLOCKS).collect();
    let noise: Vec<_> = unrelated.take(BLOCKS).collect();
    real[REAL_SEED] = real_block.clone();
    let forged = collide(noise[COLLIDING_SEED].clone(), target);
    assert_ne!(forged, real_block);
    for (a, b) in [
        (REAL_SEED - 1, COLLIDING_SEED - 1),
        (REAL_SEED + 1, COLLIDING_SEED + 1),
    ] {
        assert_ne!(checksum(&real[a]), checksum(&noise[b]));
    }

    let files: Vec<_> = (0..3)
        .map(|id| FileInfo {
            id: FileId(id),
            size: (BLOCKS * BLOCK) as u64,
            compat: Compat {
                owner: None,
                nodatasum: false,
            },
        })
        .collect();
    for modulus in [1, 64] {
        let options = Options {
            block_size: BLOCK as u64,
            min_size: 128 * 1024,
            policy: SamplingPolicy::new(modulus).unwrap(),
            max_entries: 1000,
        };
        for noise_id in 0..3 {
            let copies: Vec<_> = (0..3).filter(|&id| id != noise_id).collect();
            let mut source = Bytes {
                files: std::array::from_fn(|id| {
                    if id == noise_id { &noise } else { &real }.concat()
                }),
                reads: 0,
            };
            let (baseline, before) = source.find(&files, options);
            let at = COLLIDING_SEED * BLOCK;
            source.files[noise_id][at..at + BLOCK].copy_from_slice(&forged);
            let (candidates, coverage) = source.find(&files, options);
            assert_eq!(candidates, baseline);
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].len_bytes(), files[0].size);
            assert_eq!(
                candidates[0]
                    .members()
                    .map(|p| p.file.0)
                    .collect::<Vec<_>>(),
                copies
            );
            assert!(source.confirm(candidates[0].clone()).is_some());
            // Equal native hashes never certify bytes, even at the seed.
            let mut members = vec![
                FilePos {
                    file: FileId(copies[0]),
                    offset: (REAL_SEED * BLOCK) as u64,
                },
                FilePos {
                    file: FileId(noise_id),
                    offset: (COLLIDING_SEED * BLOCK) as u64,
                },
            ];
            members.sort_unstable();
            assert!(
                source
                    .confirm(Candidate {
                        members: Members::Explicit(members),
                        len: BLOCK as u64,
                    })
                    .is_none()
            );
            assert!(coverage.counts.below_min_size_segments >= 2);
            assert_eq!(coverage.counts.divergent_buckets, 0);
            assert!(coverage.files.iter().all(|f| !f.selection_uncertain));
            assert!(!coverage.incomplete());
            assert_eq!(
                coverage.counts.retirement_loss_bound_blocks,
                before.counts.retirement_loss_bound_blocks
            );
            if modulus == 1 {
                assert_eq!(coverage.counts.retirement_loss_bound_blocks, 0);
            } else {
                assert_eq!(coverage.counts.indexed_buckets, 1);
                assert_eq!(coverage.counts.indexed_occurrences, 3);
            }
            for order in [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
                let permuted = order.map(|i| files[i]);
                assert_eq!(
                    source.find(&permuted, options),
                    (candidates.clone(), coverage.clone())
                );
            }
        }
    }
}

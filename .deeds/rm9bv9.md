---
blocked-by: [38zxgr]
---
# csum: native btrfs data checksum algorithms

Userspace implementations (crates are fine) of crc32c, xxhash64, sha256,
blake2b exactly as btrfs computes data csums (seed, final xor, output byte
order, truncation to csum_size). Verified in the VM against GET_CSUMS output
for every csum type (mkfs.btrfs --csum).

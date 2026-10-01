---
blocked-by: [32ake7, rm9bv9, ma8jzw]
---
# fingerprint + nominate + confirm (whole-file)

Block hashes from GET_CSUMS with read fallback using src/csum, EOF partial
block by reading, change bracketing (statx before/after; inode transid in root
mode). Whole-file grouping by (size, NODATASUM, owner unless cross-owner) and
block-hash sequence. Confirm with keyed BLAKE3 read when the csum algorithm is
not collision resistant. NOREUSE fadvise on discovery reads.

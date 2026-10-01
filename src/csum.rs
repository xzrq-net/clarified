//! Native btrfs data checksums, computed exactly as `btrfs_csum` (fs/btrfs/fs.c:44-63) does.
//!
//! | type     | algorithm                                   | bytes                  |
//! |----------|---------------------------------------------|------------------------|
//! | crc32c   | CRC-32C: `~crc32c(~0, data)`                | 4, little-endian u32   |
//! | xxhash64 | XXH64, seed 0                               | 8, little-endian u64   |
//! | sha256   | SHA-256                                     | 32, digest as produced |
//! | blake2b  | unkeyed BLAKE2b, digest-length parameter 32 | 32, digest as produced |
//!
//! BLAKE2b with digest length 32 is not BLAKE2b-512 truncated: the length is part of the
//! parameter block, so the two outputs are unrelated.
//!
//! The kernel stores one csum per sector. To reproduce a stored csum, pass exactly one full
//! sector ([`crate::sys::FsInfo::sectorsize`] bytes). Any other length hashes exactly the
//! bytes given, with no padding: useful for fingerprinting a file's partial tail sector, but
//! not comparable with stored csums. Fresh writes zero-pad the stored EOF sector; truncating
//! a persisted extent can retain old nonzero bytes beyond EOF. Always read and hash only the
//! visible bytes of a partial EOF block for fingerprinting, regardless of GET_CSUMS output.

use std::fmt;

use sha2::Digest;

use crate::sys::CsumType;

const MAX_SIZE: usize = 32;

/// One checksum, `as_bytes().len()` bytes long (4, 8 or 32, per algorithm).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Checksum {
    /// Zero past `len`, so derived equality and hashing see only the checksum.
    buf: [u8; MAX_SIZE],
    len: u8,
}

impl Checksum {
    fn new(bytes: &[u8]) -> Self {
        let mut buf = [0; MAX_SIZE];
        buf[..bytes.len()].copy_from_slice(bytes);
        Checksum {
            buf,
            len: bytes.len() as u8,
        }
    }

    /// A checksum as btrfs stores it, e.g. one GET_CSUMS returned.
    ///
    /// # Panics
    ///
    /// If `bytes` is longer than any supported checksum (32 bytes).
    pub fn from_stored(bytes: &[u8]) -> Self {
        assert!(bytes.len() <= MAX_SIZE, "a {}-byte checksum", bytes.len());
        Checksum::new(bytes)
    }

    /// The checksum in the byte format btrfs stores it in.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

/// The filesystem uses a checksum type this code doesn't implement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedCsumType(pub u16);

impl fmt::Display for UnsupportedCsumType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported btrfs csum type {}", self.0)
    }
}

impl std::error::Error for UnsupportedCsumType {}

/// The checksum of exactly `data` under `csum_type`. See the module docs for which inputs
/// match the kernel's stored csums.
pub fn compute(csum_type: CsumType, data: &[u8]) -> Result<Checksum, UnsupportedCsumType> {
    let sum = match csum_type {
        CsumType::Crc32c => Checksum::new(&crc32c::crc32c(data).to_le_bytes()),
        CsumType::XxHash64 => Checksum::new(&xxhash_rust::xxh64::xxh64(data, 0).to_le_bytes()),
        CsumType::Sha256 => Checksum::new(&sha2::Sha256::digest(data)),
        CsumType::Blake2b => Checksum::new(&blake2::Blake2b256::digest(data)),
        CsumType::Other(id) => return Err(UnsupportedCsumType(id)),
    };
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(sum: Checksum) -> String {
        sum.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sum(csum_type: CsumType, data: &[u8]) -> String {
        hex(compute(csum_type, data).unwrap())
    }

    // Known answers, cross-checked against independent implementations (Python hashlib, a
    // bitwise CRC-32C, xxhsum). Integer algorithms are shown in stored little-endian order.
    #[test]
    fn known_answers() {
        use CsumType::*;
        let cases: [(CsumType, &[u8], &str); 8] = [
            (Crc32c, b"", "00000000"),
            (Crc32c, b"123456789", "839206e3"),     // 0xe3069283
            (XxHash64, b"", "99e9d85137db46ef"),    // 0xef46db3751d8e999
            (XxHash64, b"abc", "990977adf52cbc44"), // 0x44bc2cf5ad770999
            (
                Sha256,
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                Sha256,
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                Blake2b,
                b"",
                "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
            ),
            (
                Blake2b,
                b"abc",
                "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
            ),
        ];
        for (csum_type, data, want) in cases {
            assert_eq!(sum(csum_type, data), want, "{csum_type:?} {data:?}");
        }
    }

    #[test]
    fn sizes_match_kernel_table() {
        // btrfs_csums[].size, fs/btrfs/fs.c:13-16.
        let sizes = [
            (CsumType::Crc32c, 4),
            (CsumType::XxHash64, 8),
            (CsumType::Sha256, 32),
            (CsumType::Blake2b, 32),
        ];
        let sector = [0xa5; 4096];
        for (csum_type, size) in sizes {
            for data in [&sector[..], &sector[..1], &[]] {
                assert_eq!(compute(csum_type, data).unwrap().as_bytes().len(), size);
            }
        }
    }

    #[test]
    fn hashes_exact_length() {
        // A short tail is not zero-padded to a sector.
        let sector = [0; 4096];
        for csum_type in [
            CsumType::Crc32c,
            CsumType::XxHash64,
            CsumType::Sha256,
            CsumType::Blake2b,
        ] {
            let full = compute(csum_type, &sector).unwrap();
            let short = compute(csum_type, &sector[..100]).unwrap();
            assert_ne!(full, short, "{csum_type:?}");
        }
    }

    #[test]
    fn unsupported_type_is_an_error() {
        for id in [4, 5, u16::MAX] {
            assert_eq!(
                compute(CsumType::Other(id), b"x"),
                Err(UnsupportedCsumType(id))
            );
        }
    }
}

//! Confirmation of nominated classes by content (docs/design.md "Confirm").
//!
//! crc32c and xxhash64 csums can be crafted to collide, so a file with
//! different bytes could join a class by its block hashes, win the source
//! rank, and turn every real dedupe into `EBADE`. Reading every member and
//! comparing a keyed BLAKE3 hash of its bytes splits such a file off. The
//! key is secret: random, kept only in the private cache (or for one run
//! without it), so collisions can't be precomputed.

use std::os::fd::BorrowedFd;

use super::Problem;
use super::fingerprint::{Digest, READ_CHUNK, read_exact_at};
use super::layout::Layout;
use crate::sys::{CsumType, Errno};

/// Whether classes nominated under `csum_type` need confirming.
pub(super) fn needed(csum_type: CsumType) -> bool {
    match csum_type {
        CsumType::Crc32c | CsumType::XxHash64 => true,
        CsumType::Sha256 | CsumType::Blake2b => false,
        // Never nominated: scan refuses unsupported csum types.
        CsumType::Other(_) => true,
    }
}

/// The secret key of confirmation digests. A cache keeps it with the
/// digests it made, so that they stay comparable across runs; never print it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ConfirmKey(pub [u8; 32]);

impl std::fmt::Debug for ConfirmKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConfirmKey(..)")
    }
}

impl ConfirmKey {
    pub fn random() -> ConfirmKey {
        let mut key = [0; 32];
        let mut filled = 0;
        while filled < key.len() {
            let rest = &mut key[filled..];
            // SAFETY: getrandom writes at most rest.len() bytes into rest.
            let got = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
            match usize::try_from(got) {
                Ok(n) => filled += n,
                Err(_) => {
                    let errno = Errno::from_io_error(&std::io::Error::last_os_error());
                    assert_eq!(errno, Some(Errno::INTR), "getrandom failed");
                }
            }
        }
        ConfirmKey(key)
    }
}

/// The keyed BLAKE3 hash of the file's data below `size`: each data span
/// of `layout` (its start, end, then its bytes). The rest is holes and
/// prealloc, which read as zeros, and fingerprinting already showed that
/// every member of a class has them at the same blocks. Reading only data
/// keeps a huge sparse file cheap. Pages read here stay cached (no
/// `NOREUSE`): the kernel compares the same bytes at apply.
pub(super) fn content_digest(
    fd: BorrowedFd<'_>,
    size: u64,
    layout: &Layout,
    key: &ConfirmKey,
    bytes_read: &mut u64,
) -> Result<Digest, Problem> {
    let mut hasher = blake3::Hasher::new_keyed(&key.0);
    let mut buf = Vec::new();
    for span in layout.data_spans(size) {
        hasher.update(&span.start.to_le_bytes());
        hasher.update(&span.end.to_le_bytes());
        let mut offset = span.start;
        while offset < span.end {
            let len = (span.end - offset).min(READ_CHUNK as u64) as usize;
            buf.resize(len, 0);
            read_exact_at(fd, &mut buf, offset)?;
            hasher.update(&buf);
            *bytes_read += len as u64;
            offset += len as u64;
        }
    }
    Ok(Digest(*hasher.finalize().as_bytes()))
}

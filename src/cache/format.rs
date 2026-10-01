//! Wire format v1. All integers are little endian, with no implicit padding.
//!
//! Header (48 bytes): magic[16], version:u32, section_count:u32, fsid[16],
//! total_file_bytes:u64. Exactly two sections follow, in order. Each has
//! kind:u32, revision:u32, payload_bytes:u64, record_count:u64 (24 bytes).
//! Section 1 rev 1: fingerprints, 93 bytes/record. Section 2 rev 1:
//! rejections, 136 bytes/record. Trailer: BLAKE3 of every preceding byte.
//!
//! Identity: subvol:u64, ino:u64, generation:u32. Marker: size:u64,
//! mtime:(sec:i64,nsec:u32), ctime:(sec:i64,nsec:u32). Fingerprint record:
//! last_seen:u64, identity, marker, nodatasum:u8 (0/1), digest[32]. Rejection:
//! last_seen:u64, src identity, src marker, src_offset:u64, dst identity,
//! dst marker, dst_offset:u64, len:u64. Digest is scan's v1 sequence digest.
//!
//! Section IDs 3 (pinned sampling policy) and 4 (per-file samples) are
//! reserved for M4. Adding them, changing a field/domain/expiry semantics,
//! or changing scan's fingerprint domain requires a file-version bump.
//! Unknown file/section versions are ignored AND write-protected. M4's new
//! reader can explicitly migrate v1; it must choose and then persist the
//! first sampling policy. No reader may silently drop an unknown section.
//!
//! There are no on-disk Rust layouts, usize values or variable-sized records.
//! Validate the byte budget and exact section lengths before allocating.

use super::{Data, FileFingerprint, Invalid, MAX_AGE, MAX_FILE_BYTES, Seen};
use crate::apply::Rejection;
use crate::scan::{ContentMarker, Digest, Fingerprint};
use crate::sys::Timestamp;
use crate::walk::Identity;

pub(super) const MAGIC: &[u8; 16] = b"CLARIFIED-CACHE\0";
const VERSION: u32 = 1;
const HEADER: usize = 48;
const SECTION: usize = 24;
const TRAILER: usize = 32;
const FINGERPRINT: usize = 93;
const REJECTION: usize = 136;
const OVERHEAD: usize = HEADER + 2 * SECTION + TRAILER;

fn corrupt(problem: &'static str) -> Invalid {
    Invalid::Corrupt(problem)
}

pub(super) fn decode(bytes: &[u8], fsid: [u8; 16]) -> Result<Data, Invalid> {
    if !bytes.starts_with(MAGIC) {
        return Err(Invalid::WrongMagic);
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Invalid::TooLarge);
    }
    let mut r = Reader(&bytes[16..]);
    let version = r.u32()?;
    if version != VERSION {
        return Err(Invalid::Version(version));
    }
    let sections = r.u32()?;
    if r.array::<16>()? != fsid {
        return Err(Invalid::Filesystem);
    }
    if r.u64()? != bytes.len() as u64 {
        return Err(corrupt("file length"));
    }
    if bytes.len() < OVERHEAD {
        return Err(corrupt("truncated file"));
    }
    let (body, trailer) = bytes.split_at(bytes.len() - TRAILER);
    if blake3::hash(body).as_bytes() != trailer {
        return Err(corrupt("BLAKE3 mismatch"));
    }
    // A future section must not be dropped even if the writer forgot to bump
    // the enclosing version. Check every framed section before interpretation.
    let mut sections_reader = Reader(&body[HEADER..]);
    if sections as usize > sections_reader.0.len() / SECTION {
        return Err(corrupt("section count"));
    }
    for _ in 0..sections {
        let kind = sections_reader.u32()?;
        let version = sections_reader.u32()?;
        let len = sections_reader.u64()?;
        sections_reader.u64()?;
        sections_reader.take_usize(len)?;
        if !matches!((kind, version), (1 | 2, 1)) {
            return Err(Invalid::Section { kind, version });
        }
    }
    if sections != 2 || !sections_reader.0.is_empty() {
        return Err(corrupt("section framing"));
    }
    let mut r = Reader(&body[HEADER..]);
    let (mut files, count) = r.section(1, FINGERPRINT)?;
    let mut fingerprints = Vec::with_capacity(count);
    for _ in 0..count {
        let last_seen = files.u64()?;
        let identity = files.identity()?;
        let marker = files.marker()?;
        let nodatasum = match files.array::<1>()?[0] {
            0 => false,
            1 => true,
            _ => return Err(corrupt("nodatasum boolean")),
        };
        let digest = Digest(files.array()?);
        fingerprints.push(Seen {
            last_seen,
            value: FileFingerprint {
                identity,
                fingerprint: Fingerprint {
                    marker,
                    nodatasum,
                    digest,
                },
            },
        });
    }
    let (mut rejected, count) = r.section(2, REJECTION)?;
    let mut rejections = Vec::with_capacity(count);
    for _ in 0..count {
        let last_seen = rejected.u64()?;
        let value = Rejection {
            src: rejected.identity()?,
            src_marker: rejected.marker()?,
            src_offset: rejected.u64()?,
            dst: rejected.identity()?,
            dst_marker: rejected.marker()?,
            dst_offset: rejected.u64()?,
            len: rejected.u64()?,
        };
        check_rejection(&value)?;
        rejections.push(Seen { last_seen, value });
    }
    if !r.0.is_empty() {
        return Err(corrupt("trailing data"));
    }
    Ok(Data {
        fingerprints,
        rejections,
    })
}

pub(super) fn encode(data: &Data, fsid: [u8; 16], now: u64) -> Result<Vec<u8>, Invalid> {
    let fresh = |seen: u64| now.saturating_sub(seen) < MAX_AGE;
    let files = data.fingerprints.iter().filter(|v| fresh(v.last_seen));
    let rejected = data.rejections.iter().filter(|v| fresh(v.last_seen));
    let nf = files.clone().count();
    let nr = rejected.clone().count();
    let size = nf
        .checked_mul(FINGERPRINT)
        .and_then(|n| nr.checked_mul(REJECTION).and_then(|r| n.checked_add(r)))
        .and_then(|n| n.checked_add(OVERHEAD))
        .filter(|&n| n <= MAX_FILE_BYTES)
        .ok_or(Invalid::TooLarge)?;
    let mut w = Writer(Vec::with_capacity(size));
    w.0.extend(MAGIC);
    w.u32(VERSION);
    w.u32(2);
    w.0.extend(fsid);
    w.u64(size as u64);
    w.section(1, nf, FINGERPRINT);
    for entry in files {
        let FileFingerprint {
            identity,
            fingerprint,
        } = entry.value;
        w.u64(entry.last_seen.min(now));
        w.identity(identity);
        w.marker(fingerprint.marker)?;
        w.0.push(u8::from(fingerprint.nodatasum));
        w.0.extend(fingerprint.digest.0);
    }
    w.section(2, nr, REJECTION);
    for entry in rejected {
        let v = entry.value;
        check_rejection(&v)?;
        w.u64(entry.last_seen.min(now));
        w.identity(v.src);
        w.marker(v.src_marker)?;
        w.u64(v.src_offset);
        w.identity(v.dst);
        w.marker(v.dst_marker)?;
        w.u64(v.dst_offset);
        w.u64(v.len);
    }
    w.0.extend(*blake3::hash(&w.0).as_bytes());
    debug_assert_eq!(w.0.len(), size);
    Ok(w.0)
}

fn check_rejection(r: &Rejection) -> Result<(), Invalid> {
    if r.len == 0
        || r.src_offset
            .checked_add(r.len)
            .is_none_or(|end| end > r.src_marker.size)
        || r.dst_offset
            .checked_add(r.len)
            .is_none_or(|end| end > r.dst_marker.size)
    {
        return Err(corrupt("rejection range"));
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Invalid> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| corrupt("truncated field"))?;
        self.0 = tail;
        Ok(head)
    }
    fn take_usize(&mut self, n: u64) -> Result<&'a [u8], Invalid> {
        self.take(usize::try_from(n).map_err(|_| corrupt("length overflow"))?)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Invalid> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u32(&mut self) -> Result<u32, Invalid> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Invalid> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn identity(&mut self) -> Result<Identity, Invalid> {
        Ok(Identity {
            subvol: self.u64()?,
            ino: self.u64()?,
            generation: self.u32()?,
        })
    }
    fn timestamp(&mut self) -> Result<Timestamp, Invalid> {
        let sec = i64::from_le_bytes(self.array()?);
        let nsec = self.u32()?;
        if nsec >= 1_000_000_000 {
            return Err(corrupt("timestamp nanoseconds"));
        }
        Ok(Timestamp { sec, nsec })
    }
    fn marker(&mut self) -> Result<ContentMarker, Invalid> {
        Ok(ContentMarker {
            size: self.u64()?,
            mtime: self.timestamp()?,
            ctime: self.timestamp()?,
        })
    }
    fn section(&mut self, expected: u32, width: usize) -> Result<(Reader<'a>, usize), Invalid> {
        if self.u32()? != expected || self.u32()? != 1 {
            return Err(corrupt("section order"));
        }
        let len = self.u64()?;
        let count = self.u64()?;
        let bytes = self.take_usize(len)?;
        if len % width as u64 != 0 || count != len / width as u64 {
            return Err(corrupt("record count"));
        }
        Ok((Reader(bytes), bytes.len() / width))
    }
}
struct Writer(Vec<u8>);
impl Writer {
    fn u32(&mut self, v: u32) {
        self.0.extend(v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend(v.to_le_bytes());
    }
    fn identity(&mut self, v: Identity) {
        self.u64(v.subvol);
        self.u64(v.ino);
        self.u32(v.generation);
    }
    fn marker(&mut self, v: ContentMarker) -> Result<(), Invalid> {
        self.u64(v.size);
        for t in [v.mtime, v.ctime] {
            if t.nsec >= 1_000_000_000 {
                return Err(corrupt("timestamp nanoseconds"));
            }
            self.0.extend(t.sec.to_le_bytes());
            self.u32(t.nsec);
        }
        Ok(())
    }
    fn section(&mut self, kind: u32, count: usize, width: usize) {
        self.u32(kind);
        self.u32(1);
        self.u64((count * width) as u64);
        self.u64(count as u64);
    }
}

#[cfg(test)]
mod tests;

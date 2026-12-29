//! The cache file, format version 6. All integers are little endian, without
//! padding.
//!
//! - Header, 84 bytes: magic\[16\], version:u32, csum_type:u32,
//!   sector_size:u32, fsid\[16\], then the number of records of each kind
//!   below, 5 × u64.
//! - Fingerprints, 93 bytes each: last_seen:u64, identity, marker,
//!   nodatasum:u8, digest\[32\].
//! - Rejections, 136 bytes each: last_seen:u64, then identity, marker and
//!   offset:u64 of the source and of the destination, len:u64.
//! - Files with block hashes, 78 bytes each: last_seen:u64, identity, marker,
//!   nodatasum:u8, width:u8 (bytes per csum), spans:u64, blocks:u64.
//! - Their spans in turn, 16 bytes each: first_block:u64, blocks:u64.
//! - Their csums in turn, counted in bytes.
//! - Trailer: BLAKE3 of all that.
//!
//! Identity: subvol:u64, ino:u64, generation:u32. Marker: size:u64, then
//! mtime and ctime as sec:i64, nsec:u32.
//!
//! A file has a fingerprint or block hashes, not both. The version changes with
//! this layout and with what a record means: the fingerprint's or block hashes'
//! definition, or when one expires.

use std::io::{self, Write};

use super::{
    Data, FileFingerprint, FileHashes, Invalid, MAX_AGE, MAX_FILE_BYTES, SaveReport, Seen,
};
use crate::apply::Rejection;
use crate::scan::{BlockHashes, ContentMarker, Digest, Fingerprint};
use crate::sys::{CsumType, FsInfo, Timestamp};
use crate::walk::Identity;

const MAGIC: &[u8; 16] = b"CLARIFIED-CACHE\0";
const VERSION: u32 = 6;
const HEADER: usize = 84;
const FINGERPRINT: usize = 93;
const REJECTION: usize = 136;
const HASHES: usize = 78;
const SPAN: usize = 16;
const TRAILER: usize = 32;

/// What a cache file belongs to: the filesystem, and what its hashes are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Owner {
    pub fsid: [u8; 16],
    /// The kernel's `BTRFS_CSUM_TYPE_*`.
    pub csum_type: u32,
    pub sector_size: u32,
}

impl Owner {
    pub fn of(fs: &FsInfo) -> Owner {
        let csum_type = match fs.csum_type {
            CsumType::Crc32c => 0,
            CsumType::XxHash64 => 1,
            CsumType::Sha256 => 2,
            CsumType::Blake2b => 3,
            CsumType::Other(id) => u32::from(id),
        };
        Owner {
            fsid: fs.fsid,
            csum_type,
            sector_size: fs.sectorsize,
        }
    }
}

pub(super) fn decode(bytes: &[u8], owner: Owner) -> Result<Data, Invalid> {
    let corrupt = Invalid::Corrupt;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(corrupt("larger than 1 GiB"));
    }
    let mut header = Reader(bytes);
    if header.array()? != *MAGIC {
        return Err(corrupt("not a clarified cache"));
    }
    let version = header.u32()?;
    if version != VERSION {
        return Err(Invalid::Version(version));
    }
    let body = bytes.len().checked_sub(TRAILER).ok_or(TRUNCATED)?;
    let (body, trailer) = bytes.split_at(body);
    if blake3::hash(body).as_bytes() != trailer {
        return Err(corrupt("BLAKE3 mismatch"));
    }

    // From here on it is what `encode` wrote.
    let mut r = Reader(&body[MAGIC.len() + 4..]);
    let made_for = Owner {
        csum_type: r.u32()?,
        sector_size: r.u32()?,
        fsid: r.array()?,
    };
    if made_for.fsid != owner.fsid {
        return Err(corrupt("another filesystem's"));
    }
    if made_for != owner {
        return Err(Invalid::Checksums);
    }
    let [fingerprints, rejections, files, spans, csums] =
        [r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?];
    let mut fingerprints = r.records(fingerprints, FINGERPRINT)?;
    let mut rejections = r.records(rejections, REJECTION)?;
    let mut files = r.records(files, HASHES)?;
    let mut spans = r.records(spans, SPAN)?;
    let mut csums = r.records(csums, 1)?;

    let mut data = Data::default();
    while !fingerprints.0.is_empty() {
        data.fingerprints.push(Seen {
            last_seen: fingerprints.u64()?,
            value: FileFingerprint {
                identity: fingerprints.identity()?,
                fingerprint: Fingerprint {
                    marker: fingerprints.marker()?,
                    nodatasum: fingerprints.u8()? != 0,
                    digest: Digest(fingerprints.array()?),
                },
            },
        });
    }
    while !rejections.0.is_empty() {
        data.rejections.push(Seen {
            last_seen: rejections.u64()?,
            value: Rejection {
                src: rejections.identity()?,
                src_marker: rejections.marker()?,
                src_offset: rejections.u64()?,
                dst: rejections.identity()?,
                dst_marker: rejections.marker()?,
                dst_offset: rejections.u64()?,
                len: rejections.u64()?,
            },
        });
    }
    while !files.0.is_empty() {
        let last_seen = files.u64()?;
        let identity = files.identity()?;
        let marker = files.marker()?;
        let nodatasum = files.u8()? != 0;
        let width = files.u8()?;
        let (span_count, blocks) = (files.u64()?, files.u64()?);
        let mut own = spans.records(span_count, SPAN)?;
        let mut list = Vec::new();
        while !own.0.is_empty() {
            list.push((own.u64()?, own.u64()?));
        }
        let own = csums.records(blocks, usize::from(width))?;
        let hashes =
            BlockHashes::from_parts(list, own.0.to_vec(), width).ok_or(corrupt("block hashes"))?;
        data.hashes.push(Seen {
            last_seen,
            value: FileHashes {
                identity,
                marker,
                nodatasum,
                hashes,
            },
        });
    }
    Ok(data)
}

/// Drops the entries that expired by `now`, then the oldest until the file
/// fits `limit` bytes. Fingerprints go first: block hashes also tell what a
/// fingerprint does, and partial matching needs them. Rejections go last: they
/// keep a run from planning again what the kernel refused, at two reads of the
/// data each time.
pub(super) fn prepare(data: &mut Data, now: u64, limit: usize) -> SaveReport {
    let expired = expire(&mut data.fingerprints, now)
        + expire(&mut data.rejections, now)
        + expire(&mut data.hashes, now);
    let mut excess = encoded_size(data).saturating_sub(limit);
    let evicted = evict(&mut data.fingerprints, &mut excess, |_| FINGERPRINT)
        + evict(&mut data.hashes, &mut excess, hashes_size)
        + evict(&mut data.rejections, &mut excess, |_| REJECTION);
    SaveReport { expired, evicted }
}

fn expire<T>(entries: &mut Vec<Seen<T>>, now: u64) -> usize {
    let before = entries.len();
    entries.retain_mut(|e| {
        // A clock set back must not make an entry immortal.
        e.last_seen = e.last_seen.min(now);
        now - e.last_seen < MAX_AGE
    });
    before - entries.len()
}

fn evict<T>(entries: &mut Vec<Seen<T>>, excess: &mut usize, size: fn(&T) -> usize) -> usize {
    if *excess == 0 {
        return 0;
    }
    entries.sort_by_key(|e| e.last_seen);
    let mut n = 0;
    while *excess > 0 && n < entries.len() {
        *excess = excess.saturating_sub(size(&entries[n].value));
        n += 1;
    }
    entries.drain(..n);
    n
}

fn hashes_size(file: &FileHashes) -> usize {
    HASHES + file.hashes.spans().len() * SPAN + file.hashes.csums().len()
}

fn encoded_size(data: &Data) -> usize {
    HEADER
        + data.fingerprints.len() * FINGERPRINT
        + data.rejections.len() * REJECTION
        + (data.hashes.iter())
            .map(|h| hashes_size(&h.value))
            .sum::<usize>()
        + TRAILER
}

/// Writes the file to `out`, a buffer at a time.
pub(super) fn encode(data: &Data, owner: Owner, out: &mut impl Write) -> io::Result<()> {
    let mut w = Writer {
        out,
        hasher: blake3::Hasher::new(),
        buffer: Vec::with_capacity(BUFFER),
        written: 0,
        result: Ok(()),
    };
    w.bytes(MAGIC);
    w.u32(VERSION);
    w.u32(owner.csum_type);
    w.u32(owner.sector_size);
    w.bytes(&owner.fsid);
    let hashes = || data.hashes.iter().map(|h| &h.value.hashes);
    w.u64(data.fingerprints.len() as u64);
    w.u64(data.rejections.len() as u64);
    w.u64(data.hashes.len() as u64);
    w.u64(hashes().map(|h| h.spans().len() as u64).sum());
    w.u64(hashes().map(|h| h.csums().len() as u64).sum());
    for Seen { last_seen, value } in &data.fingerprints {
        w.u64(*last_seen);
        w.identity(value.identity);
        w.marker(value.fingerprint.marker);
        w.bytes(&[u8::from(value.fingerprint.nodatasum)]);
        w.bytes(&value.fingerprint.digest.0);
    }
    for Seen { last_seen, value } in &data.rejections {
        w.u64(*last_seen);
        w.identity(value.src);
        w.marker(value.src_marker);
        w.u64(value.src_offset);
        w.identity(value.dst);
        w.marker(value.dst_marker);
        w.u64(value.dst_offset);
        w.u64(value.len);
    }
    for Seen { last_seen, value } in &data.hashes {
        let width = value.hashes.width();
        w.u64(*last_seen);
        w.identity(value.identity);
        w.marker(value.marker);
        w.bytes(&[u8::from(value.nodatasum), width]);
        w.u64(value.hashes.spans().len() as u64);
        w.u64(value.hashes.csums().len() as u64 / u64::from(width).max(1));
    }
    for &(start, count) in hashes().flat_map(|h| h.spans()) {
        w.u64(start);
        w.u64(count);
    }
    for h in hashes() {
        w.bytes(h.csums());
    }
    let written = w.finish()?;
    debug_assert_eq!(written, encoded_size(data));
    Ok(())
}

const TRUNCATED: Invalid = Invalid::Corrupt("truncated");

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Invalid> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(TRUNCATED)?;
        self.0 = tail;
        Ok(head)
    }

    /// The next `count` records of `width` bytes.
    fn records(&mut self, count: u64, width: usize) -> Result<Reader<'a>, Invalid> {
        let bytes = usize::try_from(count)
            .ok()
            .and_then(|n| n.checked_mul(width));
        Ok(Reader(self.take(bytes.ok_or(TRUNCATED)?)?))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Invalid> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }

    fn u8(&mut self) -> Result<u8, Invalid> {
        Ok(u8::from_le_bytes(self.array()?))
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
        Ok(Timestamp {
            sec: i64::from_le_bytes(self.array()?),
            nsec: self.u32()?,
        })
    }

    fn marker(&mut self) -> Result<ContentMarker, Invalid> {
        Ok(ContentMarker {
            size: self.u64()?,
            mtime: self.timestamp()?,
            ctime: self.timestamp()?,
        })
    }
}

/// Bytes written and hashed at a time.
const BUFFER: usize = 1 << 16;

/// Writes `out`, hashing on the way. An error is kept for the end.
struct Writer<'a, W> {
    out: &'a mut W,
    hasher: blake3::Hasher,
    buffer: Vec<u8>,
    written: usize,
    result: io::Result<()>,
}

impl<W: Write> Writer<'_, W> {
    fn bytes(&mut self, bytes: &[u8]) {
        if self.buffer.len() + bytes.len() > BUFFER {
            self.flush();
        }
        if bytes.len() > BUFFER {
            self.write(bytes);
        } else {
            self.buffer.extend(bytes);
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.written += bytes.len();
        if self.result.is_ok() {
            self.result = self.out.write_all(bytes);
        }
    }

    fn flush(&mut self) {
        let mut buffer = std::mem::take(&mut self.buffer);
        self.write(&buffer);
        buffer.clear();
        self.buffer = buffer;
    }

    /// Writes the trailer. Returns the bytes written in all.
    fn finish(mut self) -> io::Result<usize> {
        self.flush();
        let trailer = *self.hasher.finalize().as_bytes();
        self.write(&trailer);
        self.result.map(|()| self.written)
    }

    fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }

    fn identity(&mut self, v: Identity) {
        self.u64(v.subvol);
        self.u64(v.ino);
        self.u32(v.generation);
    }

    fn marker(&mut self, v: ContentMarker) {
        self.u64(v.size);
        for t in [v.mtime, v.ctime] {
            self.bytes(&t.sec.to_le_bytes());
            self.u32(t.nsec);
        }
    }
}

#[cfg(test)]
mod tests;

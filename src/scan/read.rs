//! Reading the block hashes of every content that has to be compared, once:
//! for the digest that whole files are compared by, for partial matching's
//! sample, or for both.

use std::cmp::Reverse;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, Ordering};

use super::files::Files;
use super::fingerprint::{BlockHash, Blocks, SequenceHasher, Stop};
use super::layout::{CsumLeaf, Layout, Span};
use super::table::{Contents, Row, seen};
use super::{
    BlockHashes, Digest, Fingerprint, Pass, Phase, Problem, ScanError, Scanner, Stage, pool,
};
use crate::cache::FileFingerprint;
use crate::csum::Checksum;
use crate::extent::{self, FileInfo, HashSpan, Matcher, Sample, Sampler};
use crate::plan;
use crate::walk;

/// Contents read by a thread at a time, unless they come to a [`LARGE`] one
/// before.
const BATCH: usize = 32;
/// A content whose csums fill leaves of their own.
const LARGE: u64 = CsumLeaf::DATA;

/// What to read, for partial matching.
pub(super) struct Sampling {
    pub options: extent::Options,
    /// The contents to sample, as indexes into [`Contents::contents`], in the
    /// order of their first files' inodes. Matcher file `i` is `contents[i]`.
    pub contents: Vec<u32>,
    pub matcher: Matcher,
    /// The csum of a block of zeros.
    pub zero: Checksum,
}

/// Block hashes that were had for a content, for blocks without a stored csum.
pub(super) enum Known<'c> {
    Cached(&'c BlockHashes),
    /// Read this run, through this file (and whether it is `NODATASUM`).
    Read(walk::FileId, bool, BlockHashes),
}

impl Known<'_> {
    pub fn hashes(&self) -> &BlockHashes {
        match self {
            Known::Cached(hashes) => hashes,
            Known::Read(.., hashes) => hashes,
        }
    }
}

/// What reading the contents gave.
pub(super) struct Hashed<'c> {
    /// Per content, if it was to be compared and could be read.
    pub digests: Vec<Option<Digest>>,
    /// Per matcher file.
    pub known: Vec<Option<Known<'c>>>,
    /// For the cache, if there is one: digests that took reading data, of
    /// contents whose block hashes weren't kept.
    pub costly: Vec<FileFingerprint>,
}

/// A content to read.
#[derive(Clone, Copy)]
struct Item {
    content: u32,
    /// Its matcher file, if it is to be sampled.
    sample: Option<u32>,
    digest: bool,
}

/// What came of an [`Item`].
#[derive(Default)]
struct Outcome<'c> {
    left_out: Vec<(walk::FileId, Problem)>,
    read: Option<Read<'c>>,
    bytes_read: u64,
}

struct Read<'c> {
    file: walk::FileId,
    digest: Option<Digest>,
    sample: Option<Result<Sample, extent::InvalidInput>>,
    known: Option<Known<'c>>,
    /// Data was read.
    costly: bool,
    /// Cached hashes, or a cached digest, saved reading data.
    hit: bool,
}

impl<'a> Scanner<'a> {
    /// Reads the contents that a group compares and those to sample. The largest
    /// come first, so that none is left for one thread at the end; the others in
    /// the order of their csums, which is where those of small files lie
    /// together, however far apart their inodes are.
    pub(super) fn read(
        &mut self,
        contents: &Contents,
        mut sampling: Option<&mut Sampling>,
    ) -> Result<Hashed<'a>, ScanError> {
        let files = self.files;
        let mut items = Vec::new();
        let mut digest = vec![false; contents.contents.len()];
        // A group of one content is a class as it is.
        for group in contents.groups.iter().filter(|g| g.len() >= 2) {
            digest[group.clone()].fill(true);
        }
        let mut samples = vec![None; contents.contents.len()];
        for (i, &content) in (0..).zip(sampling.iter().flat_map(|s| &s.contents)) {
            samples[content as usize] = Some(i);
        }
        for (content, (&digest, &sample)) in (0..).zip(digest.iter().zip(&samples)) {
            if digest || sample.is_some() {
                items.push(Item {
                    content,
                    sample,
                    digest,
                });
            }
        }
        drop((digest, samples));
        let first = |item: &Item| contents.rows_of(item.content as usize)[0].file;
        let size = |item: &Item| files.marker(first(item)).size;
        items.sort_unstable_by_key(|item| {
            let large = Some(size(item)).filter(|&size| files.root && size >= LARGE);
            (
                Reverse(large),
                contents.survey(item.content as usize).csums,
                files.inventory.file(first(item)).identity,
            )
        });

        self.stats.pass = Some(Pass::over(items.iter().map(size)));
        let cancelled = AtomicBool::new(self.cancel_now());
        let mut hashed = Hashed {
            digests: vec![None; contents.contents.len()],
            known: Vec::new(),
            costly: Vec::new(),
        };
        let sampled = sampling.as_ref().map_or(0, |s| s.contents.len());
        hashed.known.resize_with(sampled, || None);
        let options = (sampling.as_ref()).map(|s| (s.options, s.zero));
        let work = |batch: &[Item]| -> Vec<(Item, Outcome<'a>)> {
            let read = |&item| read_content(files, contents, item, options, &cancelled);
            batch.iter().map(|item| (*item, read(item))).collect()
        };
        let mut rest = &items[..];
        let batches = std::iter::from_fn(|| {
            let mut bytes = 0;
            let len = (rest.iter().take(BATCH))
                .take_while(|&item| {
                    let fits = bytes < LARGE;
                    bytes = bytes.saturating_add(size(item));
                    fits
                })
                .count();
            let (batch, after) = rest.split_at(len);
            rest = after;
            (len > 0 && !cancelled.load(Ordering::Relaxed)).then_some(batch)
        });
        let mut left_out = Vec::new();
        pool::unordered(batches, work, |outcomes| {
            for (item, mut outcome) in outcomes.into_iter().flat_map(|(_, batch)| batch) {
                self.stats.done(size(&item));
                left_out.append(&mut outcome.left_out);
                self.take(item, outcome, contents, &mut sampling, &mut hashed);
            }
            self.observer.progress(Phase::Fingerprint, &self.stats);
            cancelled.store(self.cancel_now(), Ordering::Relaxed);
        })
        .map_err(ScanError::Thread)?;
        self.leave_out_all(left_out);
        (hashed.costly).sort_unstable_by_key(|fingerprint| fingerprint.identity);
        Ok(hashed)
    }

    fn take(
        &mut self,
        item: Item,
        outcome: Outcome<'a>,
        contents: &Contents,
        sampling: &mut Option<&mut Sampling>,
        hashed: &mut Hashed<'a>,
    ) {
        let files = contents.rows_of(item.content as usize).len() as u64;
        let (bytes_read, cache_hits) = if item.digest {
            (
                &mut self.stats.fingerprint_bytes_read,
                &mut self.stats.fingerprint_cache_hits,
            )
        } else {
            (
                &mut self.stats.extent_bytes_read,
                &mut self.stats.extent_cache_hits,
            )
        };
        *bytes_read += outcome.bytes_read;
        let read = outcome.read;
        *cache_hits += u64::from(read.as_ref().is_some_and(|r| r.hit));
        let Some(read) = read else { return };
        if item.sample.is_some() {
            self.stats.extent_files += 1;
            self.stats.extent_mirrors += files - 1;
        }
        if item.digest {
            self.stats.fingerprinted += files;
            self.stats.layout_shortcuts += files - 1;
            hashed.digests[item.content as usize] = read.digest;
        }
        let kept = matches!(read.known, Some(Known::Read(..)));
        if let Some(digest) = read
            .digest
            .filter(|_| read.costly && !kept && self.files.cached.is_some())
        {
            let nodatasum = contents.survey(item.content as usize).nodatasum;
            hashed.costly.push(FileFingerprint {
                identity: self.files.inventory.file(read.file).identity,
                fingerprint: Fingerprint {
                    marker: self.files.marker(read.file),
                    nodatasum,
                    digest,
                },
            });
        }
        if let (Some(i), Some(sampling)) = (item.sample, sampling) {
            hashed.known[i as usize] = read.known;
            let added = (read.sample.expect("asked for")).and_then(|s| sampling.matcher.add(s));
            if let Err(problem) = added {
                self.matcher_problem.get_or_insert(problem);
            }
        }
    }
}

/// Reads a content through the first of its files that can be.
fn read_content<'a>(
    files: &Files<'a>,
    contents: &Contents,
    item: Item,
    options: Option<(extent::Options, Checksum)>,
    cancelled: &AtomicBool,
) -> Outcome<'a> {
    let mut outcome = Outcome::default();
    let rows = contents.rows_of(item.content as usize);
    let nodatasum = seen(&rows[0]).nodatasum;
    let digest = (item.digest && item.sample.is_none())
        .then(|| (rows.iter()).find_map(|r| files.cached_digest(r.file, nodatasum)))
        .flatten();
    if digest.is_some() {
        outcome.read = Some(Read {
            file: rows[0].file,
            digest,
            sample: None,
            known: None,
            costly: false,
            hit: true,
        });
        return outcome;
    }
    let cached = (rows.iter()).find_map(|r| files.cached_hashes(r.file, nodatasum));
    let expected = contents.expected(item.content as usize, cached.is_some());
    for row in rows {
        let opened = files.open_as_surveyed(row.file, &expected);
        let read = opened.map_err(Stop::File).and_then(|fd| {
            let fd = fd.as_fd();
            read_file(
                files,
                row,
                fd,
                item,
                options,
                cached,
                cancelled,
                &mut outcome,
            )
        });
        match read {
            Ok(read) => {
                outcome.read = Some(read);
                break;
            }
            Err(Stop::Cancelled) => break,
            Err(Stop::File(problem)) => outcome.left_out.push((row.file, problem)),
        }
    }
    outcome
}

/// Reads the block hashes of a file, open as `fd`; its marker is the walk's
/// before and after.
#[allow(clippy::too_many_arguments)]
fn read_file<'a>(
    files: &Files<'a>,
    row: &Row,
    fd: BorrowedFd<'_>,
    item: Item,
    options: Option<(extent::Options, Checksum)>,
    cached: Option<&'a BlockHashes>,
    cancelled: &AtomicBool,
    outcome: &mut Outcome<'a>,
) -> Result<Read<'a>, Stop> {
    let survey = seen(row);
    let size = files.marker(row.file).size;
    let data = data_spans(files, row, fd)?;
    let mut sequence = item.digest.then(SequenceHasher::new);
    let mut sampler = item.sample.map(|i| {
        let (options, zero) = options.expect("sampling has options");
        let file = FileInfo {
            id: plan::FileId(i as usize),
            size,
            compat: files.compat(row.file, survey.nodatasum),
        };
        (Sampler::new(file, options), zero)
    });
    let mut blocks = Blocks::new(fd, size, survey.nodatasum, &files.fs).knowing(cached);
    if sampler.is_some() {
        blocks = blocks.learning(files.hash_room.share());
    }
    let hashed = blocks.sequence(
        &data,
        || cancelled.load(Ordering::Relaxed),
        |hash| {
            if let Some(sequence) = &mut sequence {
                sequence.push(&hash);
            }
            if let Some((sampler, zero)) = &mut sampler {
                sampler.push(matcher_hash(*zero, hash));
            }
        },
    );
    outcome.bytes_read += blocks.bytes_read();
    hashed?;
    files.hook(Stage::Fingerprint, row.file);
    files.still_unchanged(fd, row.file)?;
    let (costly, hit) = (blocks.used_read, blocks.used_known);
    let read = blocks.learned();
    Ok(Read {
        file: row.file,
        digest: sequence.map(SequenceHasher::finish),
        sample: sampler.map(|(sampler, _)| sampler.finish()),
        known: (read.map(|hashes| Known::Read(row.file, survey.nodatasum, hashes)))
            .or(cached.filter(|_| hit).map(Known::Cached)),
        costly,
        hit,
    })
}

/// The written data of a file within EOF, open as `fd`: read from its extents
/// again, unless the survey found no gap.
fn data_spans(files: &Files<'_>, row: &Row, fd: BorrowedFd<'_>) -> Result<Vec<Span>, Problem> {
    let block = files.block();
    let end = files.marker(row.file).size.next_multiple_of(block);
    let outline = &seen(row).outline;
    if outline.data == end {
        return Ok(vec![Span {
            start: 0,
            end,
            pieces: outline.extents as usize,
        }]);
    }
    let layout = if files.root {
        let identity = files.inventory.file(row.file).identity;
        Layout::from_items(fd, identity.subvol, identity.ino, block)?
    } else {
        Layout::from_fiemap(fd, 0..u64::MAX, block)?
    };
    Ok(layout.data_spans(end))
}

/// `hash` in the matcher's terms: written zeros apart from other data.
pub(super) fn matcher_hash(zero: Checksum, hash: BlockHash) -> HashSpan {
    let (hash, blocks) = match hash {
        BlockHash::Unwritten(blocks) => (extent::BlockHash::Unwritten, blocks),
        BlockHash::Data(sum) if sum == zero => (extent::BlockHash::Zero, 1),
        BlockHash::Data(sum) => (extent::BlockHash::Data(sum), 1),
    };
    HashSpan { hash, blocks }
}

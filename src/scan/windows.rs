//! Partial matching's lookups: windows of the block hashes of the contents it
//! sampled.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::os::fd::{AsFd, OwnedFd};

use super::fingerprint::Blocks;
use super::layout::{Layout, Span};
use super::read::{Known, matcher_hash};
use super::table::Contents;
use super::{Phase, Problem, Scanner, Stats};
use crate::csum::Checksum;
use crate::extent::{BlockHash, BlockSource, FileIssue, ReadError, WINDOW};
use crate::plan;
use crate::walk;

/// Memory for windows looked up before.
const CACHE_BYTES: usize = 32 << 20;
/// Files kept open: a walk alternates between two.
const OPEN: usize = 2;

/// The lookups were stopped by [`super::Observer::cancelled`].
#[derive(Debug)]
pub(super) struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled")
    }
}

/// Block hashes of a window, packed: walks can come back to millions.
struct Packed {
    /// Per block, whether it is data, and if not, whether written zeros.
    data: [u64; WORDS],
    zero: [u64; WORDS],
    /// The csums of the blocks that are data.
    csums: Box<[u8]>,
}

const WORDS: usize = WINDOW as usize / 64;

impl Packed {
    fn new(hashes: &[BlockHash]) -> Packed {
        let (mut data, mut zero) = ([0; WORDS], [0; WORDS]);
        let mut csums = Vec::new();
        for (i, hash) in hashes.iter().enumerate() {
            let (word, bit) = (i / 64, 1 << (i % 64));
            match hash {
                BlockHash::Data(sum) => {
                    data[word] |= bit;
                    csums.extend(sum.as_bytes());
                }
                BlockHash::Zero => zero[word] |= bit,
                BlockHash::Unwritten => {}
            }
        }
        Packed {
            data,
            zero,
            csums: csums.into(),
        }
    }

    fn unpack(&self, blocks: usize, into: &mut Vec<BlockHash>) {
        let count: usize = self.data.iter().map(|w| w.count_ones() as usize).sum();
        // One filesystem's csums all have one length.
        let mut csums = self
            .csums
            .chunks_exact((self.csums.len() / count.max(1)).max(1));
        into.extend((0..blocks).map(|i| {
            let (word, bit) = (i / 64, 1 << (i % 64));
            if self.data[word] & bit != 0 {
                let sum = csums.next().expect("one per block of data");
                BlockHash::Data(Checksum::from_stored(sum))
            } else if self.zero[word] & bit != 0 {
                BlockHash::Zero
            } else {
                BlockHash::Unwritten
            }
        }));
    }

    /// What keeping it takes, with its places in [`Windows`].
    fn bytes(&self) -> usize {
        self.csums.len() + 256
    }
}

/// Windows by (matcher file, window), the least recently used dropped first.
struct Windows {
    map: HashMap<(usize, u64), (u64, Packed)>,
    order: BTreeMap<u64, (usize, u64)>,
    clock: u64,
    /// Bytes left.
    room: usize,
}

impl Windows {
    fn new(bytes: usize) -> Windows {
        Windows {
            map: HashMap::new(),
            order: BTreeMap::new(),
            clock: 0,
            room: bytes,
        }
    }

    fn get(&mut self, key: (usize, u64)) -> Option<&Packed> {
        let (stamp, window) = self.map.get_mut(&key)?;
        self.order.remove(stamp);
        self.clock += 1;
        *stamp = self.clock;
        self.order.insert(self.clock, key);
        Some(window)
    }

    /// Adds a window that isn't there.
    fn insert(&mut self, key: (usize, u64), window: Packed) {
        while self.room < window.bytes()
            && let Some((_, oldest)) = self.order.pop_first()
        {
            let (_, dropped) = self.map.remove(&oldest).expect("in both");
            self.room += dropped.bytes();
        }
        if let Some(room) = self.room.checked_sub(window.bytes()) {
            self.room = room;
            self.clock += 1;
            self.order.insert(self.clock, key);
            self.map.insert(key, (self.clock, window));
        }
    }
}

/// The matcher's [`BlockSource`]. Every lookup is bracketed by the content
/// marker of the file it reads, whose writes were waited for before.
pub(super) struct Source<'s, 'a> {
    scanner: &'s mut Scanner<'a>,
    contents: &'s Contents,
    /// [`super::read::Sampling::contents`] and `zero`.
    sampled: &'s [u32],
    zero: Checksum,
    /// Per matcher file, the equal contents that it stands for.
    stands_for: &'s [&'s [u32]],
    known: &'s [Option<Known<'a>>],
    windows: Windows,
    /// The last used last.
    open: Vec<(walk::FileId, OwnedFd)>,
    /// Matcher files with no file left to read: they fail every later lookup
    /// too.
    failed: HashSet<usize>,
}

impl<'s, 'a> Source<'s, 'a> {
    pub fn new(
        scanner: &'s mut Scanner<'a>,
        contents: &'s Contents,
        sampled: &'s [u32],
        zero: Checksum,
        stands_for: &'s [&'s [u32]],
        known: &'s [Option<Known<'a>>],
    ) -> Self {
        Source {
            scanner,
            contents,
            sampled,
            zero,
            stands_for,
            known,
            windows: Windows::new(CACHE_BYTES),
            open: Vec::new(),
            failed: HashSet::new(),
        }
    }

    /// Reads window `window` of matcher file `i` through a file of its
    /// content, or of one of equal digest.
    fn read(&mut self, i: usize, window: u64, into: &mut Vec<BlockHash>) -> Option<()> {
        let files = self.scanner.files;
        let own = self.sampled[i];
        let equal = (self.stands_for[i].iter().copied()).filter(|&content| content != own);
        for content in std::iter::once(own).chain(equal) {
            let content = content as usize;
            // The first file not left out is the one that was sampled, or has
            // stood in for it before. Any after it equals that by the survey
            // alone, so far.
            let mut stands_in = false;
            for row in self.contents.rows_of(content) {
                if self.scanner.left.contains(&row.file) {
                    continue;
                }
                let checked = if stands_in {
                    let expected = self.contents.expected(content, true);
                    files.open_as_surveyed(row.file, &expected).map(drop)
                } else {
                    Ok(())
                };
                match checked.and_then(|()| self.read_file(i, row.file, window, into)) {
                    Ok(()) => return Some(()),
                    Err(problem) => self.scanner.leave_out(row.file, problem),
                }
                stands_in = true;
                into.clear();
            }
        }
        self.failed.insert(i);
        None
    }

    fn read_file(
        &mut self,
        i: usize,
        file: walk::FileId,
        window: u64,
        into: &mut Vec<BlockHash>,
    ) -> Result<(), Problem> {
        let files = self.scanner.files;
        let fd = match self.open.iter().position(|(open, _)| *open == file) {
            Some(at) => {
                let (_, fd) = self.open.remove(at);
                files.still_unchanged(fd.as_fd(), file)?;
                fd
            }
            None => files.reopen_unchanged(file)?,
        };
        let block = files.block();
        let size = files.marker(file).size;
        let start = window * WINDOW * block;
        let end = (size.next_multiple_of(block)).min(start + WINDOW * block);
        let nodatasum = self.contents.survey(self.sampled[i] as usize).nodatasum;
        let data = if nodatasum {
            Layout::from_fiemap(fd.as_fd(), start..end, block)?.data_spans(end)
        } else {
            vec![Span {
                start,
                end,
                pieces: 1,
            }]
        };
        let mut blocks = Blocks::new(fd.as_fd(), size, nodatasum, &files.fs)
            .knowing(self.known[i].as_ref().map(Known::hashes));
        into.resize(((end - start) / block) as usize, BlockHash::Unwritten);
        let hashed = data.into_iter().try_for_each(|mut span| {
            span.start = span.start.max(start);
            let mut at = ((span.start - start) / block) as usize;
            blocks.span(span, &mut |hash| {
                let run = matcher_hash(self.zero, hash);
                let next = at + run.blocks as usize;
                into[at..next].fill(run.hash);
                at = next;
            })
        });
        self.scanner.stats.extent_bytes_read += blocks.bytes_read();
        drop(blocks);
        hashed?;
        files.still_unchanged(fd.as_fd(), file)?;
        if self.open.len() == OPEN {
            self.open.remove(0);
        }
        self.open.push((file, fd));
        Ok(())
    }
}

impl BlockSource for Source<'_, '_> {
    type Error = Cancelled;

    fn window(
        &mut self,
        file: plan::FileId,
        window: u64,
        into: &mut Vec<BlockHash>,
    ) -> Result<(), ReadError<Cancelled>> {
        let i = file.0;
        if self.failed.contains(&i) {
            return Err(ReadError::File(FileIssue::Unavailable));
        }
        // Also where every lookup is a hit.
        if self.scanner.cancel_now() {
            return Err(ReadError::Fatal(Cancelled));
        }
        if let Some(packed) = self.windows.get((i, window)) {
            let files = self.scanner.files;
            let first = self.contents.files(self.sampled[i] as usize).next();
            let size = files.marker(first.expect("contents have files")).size;
            let blocks = size.div_ceil(files.block()) - window * WINDOW;
            packed.unpack(blocks.min(WINDOW) as usize, into);
            return Ok(());
        }
        if self.read(i, window, into).is_none() {
            return Err(ReadError::File(FileIssue::Unavailable));
        }
        self.windows.insert((i, window), Packed::new(into));
        self.scanner.stats.extent_windows += 1;
        if self.scanner.stats.extent_windows.is_multiple_of(256) {
            // How many lookups there will be isn't known.
            let stats = Stats {
                pass: None,
                ..self.scanner.stats
            };
            self.scanner.observer.progress(Phase::Match, &stats);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extent::{self, FileInfo, HashSpan, Matcher, Sampler, SamplingPolicy};
    use crate::plan::Compat;

    #[test]
    fn windows_unpack_as_packed() {
        for width in [4, 8, 32] {
            let hashes: Vec<BlockHash> = (0..WINDOW)
                .map(|i| match i % 5 {
                    0 => BlockHash::Unwritten,
                    1 => BlockHash::Zero,
                    _ => BlockHash::Data(Checksum::from_stored(&vec![i as u8; width])),
                })
                .collect();
            for hashes in [&hashes[..], &hashes[..3], &hashes[..2], &hashes[..1]] {
                let mut unpacked = Vec::new();
                Packed::new(hashes).unpack(hashes.len(), &mut unpacked);
                assert_eq!(unpacked, hashes);
            }
        }
    }

    #[test]
    fn the_windows_used_last_are_kept() {
        let window = || Packed::new(&[BlockHash::Zero]);
        let mut windows = Windows::new(3 * window().bytes() + 1);
        for i in 0..3 {
            windows.insert((0, i), window());
        }
        assert!(windows.get((0, 0)).is_some());
        windows.insert((0, 3), window());
        let kept = (0..4).filter(|&i| windows.get((0, i)).is_some());
        assert_eq!(kept.collect::<Vec<_>>(), [0, 2, 3]);
        assert_eq!((windows.map.len(), windows.order.len()), (3, 3));
    }

    /// A source with [`Source`]'s windows, over synthetic files: file pairs
    /// `2i`, `2i + 1` hold the same `blocks` blocks, unique to the pair.
    struct Fake {
        blocks: u64,
        windows: Windows,
        lookups: u64,
        fills: u64,
    }

    impl Fake {
        fn hash(file: usize, block: u64) -> BlockHash {
            let mut sum = [0; 8];
            sum[..4].copy_from_slice(&((file / 2) as u32).to_le_bytes());
            sum[4..].copy_from_slice(&(block as u32).to_le_bytes());
            BlockHash::Data(Checksum::from_stored(&sum))
        }
    }

    impl BlockSource for Fake {
        type Error = ();
        fn window(
            &mut self,
            file: plan::FileId,
            window: u64,
            into: &mut Vec<BlockHash>,
        ) -> Result<(), ReadError<()>> {
            self.lookups += 1;
            let first = window * WINDOW;
            let end = self.blocks.min(first + WINDOW);
            if let Some(packed) = self.windows.get((file.0, window)) {
                packed.unpack((end - first) as usize, into);
                return Ok(());
            }
            self.fills += 1;
            into.extend((first..end).map(|block| Fake::hash(file.0, block)));
            self.windows.insert((file.0, window), Packed::new(into));
            Ok(())
        }
    }

    /// Window fills per block compared, when `pairs` file pairs sharing
    /// `blocks` blocks are matched with room for `kept` windows.
    fn fills_per_comparison(pairs: usize, blocks: u64, kept: usize) -> f64 {
        let options = extent::Options {
            block_size: 4096,
            min_size: 128 << 10,
            policy: SamplingPolicy::new(if blocks > 256 { 64 } else { 4 }).unwrap(),
            max_entries: 1 << 24,
        };
        let mut matcher = Matcher::new(options).unwrap();
        for i in 0..2 * pairs {
            let file = FileInfo {
                id: plan::FileId(i),
                size: blocks * 4096,
                compat: Compat {
                    owner: Some(0),
                    nodatasum: false,
                },
            };
            let mut sampler = Sampler::new(file, options);
            for block in 0..blocks {
                let hash = Fake::hash(i, block);
                sampler.push(HashSpan { hash, blocks: 1 });
            }
            matcher.add(sampler.finish().unwrap()).unwrap();
        }
        let window = (0..WINDOW).map(|block| Fake::hash(0, block));
        let bytes = Packed::new(&window.collect::<Vec<_>>()).bytes();
        let mut fake = Fake {
            blocks,
            windows: Windows::new(kept * bytes),
            lookups: 0,
            fills: 0,
        };
        let mut classes = 0;
        let index = matcher.index().unwrap();
        let coverage = index.find(&mut fake, |_| classes += 1).unwrap();
        assert!(
            classes * 100 >= pairs * 99,
            "{classes} of {pairs} pairs found"
        );
        assert!(fake.fills <= fake.lookups);
        fake.fills as f64 / coverage.steps as f64
    }

    /// More pairs than windows are kept: fills stay a small fraction of the
    /// blocks compared.
    #[test]
    fn window_fills_stay_bounded_however_many_pairs_there_are() {
        let rate = fills_per_comparison(2048, 64, 1024);
        assert!(rate < 0.05, "{rate} fills per comparison");
        let rate = fills_per_comparison(16, 4096, 2);
        assert!(rate < 0.05, "{rate} fills per comparison");
    }
}

//! Which blocks of a file are indexed: one of every *stretch*, that is any run of
//! so many blocks (they overlap),
//! chosen by content alone, so that equal stretches agree on it wherever they
//! are.
use crate::csum::Checksum;
use std::collections::VecDeque;

/// The shortest stretch to pick from: what is picked is a pair of blocks.
const SHORTEST: u64 = 2;

/// The stretch, in blocks, to index `blocks` blocks by: `min`, or as much more
/// as it takes for what is picked to fit `max_entries`. (About two are picked
/// per stretch, as neighbouring stretches differ. An eighth stays free, since
/// that is an estimate.)
///
/// What a longer stretch picks, a shorter one picks too, so fewer blocks or more
/// memory only ever add to the index.
pub fn stretch(blocks: u64, min: u64, max_entries: usize) -> u64 {
    let room = max_entries - max_entries / 8;
    let fitting = blocks.saturating_mul(2).div_ceil(room.max(1) as u64);
    fitting.max(min).max(SHORTEST)
}

/// The most blocks indexed of a file's first `blocks` written ones: several times what is
/// expected, unless the content was made up to have more picked. So no one
/// file can fill the index.
pub(super) fn most_of(blocks: u64, stretch: u64) -> u64 {
    (blocks.saturating_mul(8) / stretch).saturating_add(64)
}

/// Takes a file's blocks in order, and picks of every `stretch` written ones
/// in a row the pair of neighbours with the lowest key (the last of several).
///
/// Pairs, because one weak checksum isn't enough: picking low keys makes
/// blocks that only share a crc32c meet far more often than their number
/// suggests. Two equal neighbours are never picked, so a stretch of one repeated
/// block (zeros, say) has no place in the index, where it would only be in the
/// way.
pub(super) struct Picker {
    stretch: u64,
    /// The block before, if it was written, and where the written ones began.
    before: Option<Checksum>,
    start: u64,
    /// Of the current stretch, the pairs that have no lower or equal one after
    /// them, as (key, first block): the first is the lowest.
    lowest: VecDeque<(u64, u64)>,
    /// The last one picked.
    picked: Option<u64>,
}

impl Picker {
    pub fn new(stretch: u64) -> Picker {
        debug_assert!(stretch >= SHORTEST);
        Picker {
            stretch,
            before: None,
            start: 0,
            lowest: VecDeque::new(),
            picked: None,
        }
    }

    /// `block` is next, and not written.
    pub fn gap(&mut self) {
        self.before = None;
        self.lowest.clear();
    }

    /// `block` is next, with checksum `hash`: the (key, block) that is picked
    /// of the stretch it ends, unless that is the same as of the last.
    pub fn block(&mut self, block: u64, hash: Checksum) -> Option<(u64, u64)> {
        let Some(before) = self.before.replace(hash) else {
            self.start = block;
            return None;
        };
        if before != hash {
            let key = key(before, hash);
            while self.lowest.back().is_some_and(|last| last.0 >= key) {
                self.lowest.pop_back();
            }
            self.lowest.push_back((key, block - 1));
        }
        let first = (block + 1).checked_sub(self.stretch)?;
        if first < self.start {
            return None;
        }
        while self.lowest.front().is_some_and(|lowest| lowest.1 < first) {
            self.lowest.pop_front();
        }
        let &(key, at) = self.lowest.front()?;
        (self.picked.replace(at) != Some(at)).then_some((key, at))
    }
}

/// Of checksums longer than 8 bytes, the first 8: the walk compares all of
/// them.
pub(super) fn key(a: Checksum, b: Checksum) -> u64 {
    mix(mix(first_bytes(a)).wrapping_add(first_bytes(b)))
}

fn first_bytes(hash: Checksum) -> u64 {
    let mut bytes = [0; 8];
    let len = hash.as_bytes().len().min(8);
    bytes[..len].copy_from_slice(&hash.as_bytes()[..len]);
    u64::from_le_bytes(bytes)
}

/// SplitMix64: a bijection whose every bit depends on all of `x`.
fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

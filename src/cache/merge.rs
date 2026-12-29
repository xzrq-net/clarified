//! A run's hints in, its findings back (docs/design.md "Cache"). Pure: no
//! I/O, so the bookkeeping rules are tested on the host.

use std::collections::HashSet;

use super::storage::now;
use super::{Cache, Data, MAX_AGE, Seen};
use crate::apply::Rejection;
use crate::scan::{Cached, ContentMarker, Learned};
use crate::walk::Identity;

/// What a run learned that the cache didn't have.
#[derive(Debug, Default)]
pub struct Findings {
    pub learned: Learned,
    /// The kernel said these ranges differ.
    pub rejections: Vec<Rejection>,
}

impl Cache {
    /// [`Data::record`], as of now.
    pub fn record(
        &mut self,
        findings: Findings,
        seen_with: impl Fn(Identity, ContentMarker) -> Option<bool>,
    ) -> bool {
        self.data.record(now(), findings, seen_with)
    }
}

impl Data {
    /// The entries not yet expired at time `now`.
    pub fn hints(&self, now: u64) -> Cached<'_> {
        fn live<T>(entries: &[Seen<T>], now: u64) -> impl Iterator<Item = &T> {
            (entries.iter())
                .filter(move |e| now.saturating_sub(e.last_seen) < MAX_AGE)
                .map(|e| &e.value)
        }
        Cached {
            files: live(&self.fingerprints, now)
                .map(|f| (f.identity, f))
                .collect(),
            rejections: live(&self.rejections, now).copied().collect(),
            hashes: live(&self.hashes, now).map(|h| (h.identity, h)).collect(),
        }
    }

    /// Folds in a run's findings at time `now`. `seen_with`: whether a file
    /// has that marker, if the run saw it. Returns whether anything is worth saving.
    ///
    /// - A finding replaces its file's entry, of either kind.
    /// - Entries go once a file of theirs is seen changed (a marker never comes
    ///   back: ctime only moves on). That alone is not worth saving.
    /// - A new rejection drops what is known of both its files: whatever
    ///   paired them was wrong or outdated, so the next run looks afresh.
    /// - What is known of a file is renewed while the file still has it. A
    ///   rejection isn't: the kernel says `DIFFERS` without a reason, so the
    ///   pair gets another chance once it expires.
    pub fn record(
        &mut self,
        now: u64,
        findings: Findings,
        seen_with: impl Fn(Identity, ContentMarker) -> Option<bool>,
    ) -> bool {
        let Findings {
            learned: Learned {
                fingerprints,
                hashes,
            },
            rejections,
        } = findings;
        let holds = |file, marker| seen_with(file, marker) == Some(true);
        let renewed = renew(&mut self.fingerprints, now, |f| {
            holds(f.identity, f.fingerprint.marker)
        }) | renew(&mut self.hashes, now, |h| holds(h.identity, h.marker));
        if fingerprints.is_empty() && hashes.is_empty() && rejections.is_empty() {
            return renewed;
        }

        let changed = |file, marker| seen_with(file, marker) == Some(false);
        let mut new: HashSet<Rejection> = rejections.iter().copied().collect();
        self.rejections.retain(|Seen { value: r, .. }| {
            !changed(r.src, r.src_marker) && !changed(r.dst, r.dst_marker) && !new.contains(r)
        });

        let refuted: HashSet<Identity> = (rejections.iter()).flat_map(|r| [r.src, r.dst]).collect();
        let replaced: HashSet<Identity> = (fingerprints.iter().map(|f| f.identity))
            .chain(hashes.iter().map(|h| h.identity))
            .chain(refuted.iter().copied())
            .collect();
        let stays = |file, marker| !replaced.contains(&file) && !changed(file, marker);
        (self.fingerprints).retain(|e| stays(e.value.identity, e.value.fingerprint.marker));
        (self.hashes).retain(|e| stays(e.value.identity, e.value.marker));

        let fingerprints = (fingerprints.into_iter()).filter(|f| !refuted.contains(&f.identity));
        self.fingerprints.extend(fingerprints.map(seen(now)));
        let hashes = (hashes.into_iter()).filter(|h| !refuted.contains(&h.identity));
        self.hashes.extend(hashes.map(seen(now)));
        // Once each, should a run find one twice.
        let rejections = rejections.into_iter().filter(|r| new.remove(r));
        self.rejections.extend(rejections.map(seen(now)));
        true
    }
}

fn seen<T>(now: u64) -> impl Fn(T) -> Seen<T> {
    move |value| Seen {
        last_seen: now,
        value,
    }
}

/// Dates entries past half their life now, if they still hold. Whether there
/// were any. Not expired ones: the run didn't use them.
fn renew<T>(entries: &mut [Seen<T>], now: u64, holds: impl Fn(&T) -> bool) -> bool {
    let mut renewed = false;
    for entry in entries {
        let age = now.saturating_sub(entry.last_seen);
        if (MAX_AGE / 2..MAX_AGE).contains(&age) && holds(&entry.value) {
            entry.last_seen = now;
            renewed = true;
        }
    }
    renewed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{FileFingerprint, FileHashes};
    use crate::csum::Checksum;
    use crate::scan::{BlockHashes, Digest, Fingerprint};
    use crate::sys::Timestamp;

    fn identity(ino: u64) -> Identity {
        Identity {
            subvol: 256,
            ino,
            generation: 1,
        }
    }

    fn marker(t: i64) -> ContentMarker {
        let at = Timestamp { sec: t, nsec: 0 };
        ContentMarker {
            size: 8192,
            mtime: at,
            ctime: at,
        }
    }

    /// File `ino`, last changed at `t`.
    fn fingerprint(ino: u64, t: i64) -> FileFingerprint {
        FileFingerprint {
            identity: identity(ino),
            fingerprint: Fingerprint {
                marker: marker(t),
                nodatasum: false,
                digest: Digest([ino as u8; 32]),
            },
        }
    }

    fn hashes(ino: u64, t: i64) -> FileHashes {
        let mut hashes = BlockHashes::default();
        hashes.push(7, Checksum::from_stored(&[ino as u8; 4]));
        FileHashes {
            identity: identity(ino),
            marker: marker(t),
            nodatasum: false,
            hashes,
        }
    }

    fn rejection(src: u64, dst: u64) -> Rejection {
        Rejection {
            src: identity(src),
            src_marker: marker(1),
            src_offset: 0,
            dst: identity(dst),
            dst_marker: marker(1),
            dst_offset: 0,
            len: 8192,
        }
    }

    /// Files with odd numbers were fingerprinted, the others' block hashes read.
    fn findings(files: &[(u64, i64)], rejections: &[Rejection]) -> Findings {
        let of = |odd| (files.iter().copied()).filter(move |(ino, _)| (ino % 2 == 1) == odd);
        Findings {
            learned: Learned {
                fingerprints: of(true).map(|(i, t)| fingerprint(i, t)).collect(),
                hashes: of(false).map(|(i, t)| hashes(i, t)).collect(),
            },
            rejections: rejections.to_vec(),
        }
    }

    /// (file, last changed, last seen) of the fingerprints and block hashes.
    fn entries(data: &Data) -> Vec<(u64, i64, u64)> {
        let fingerprints = (data.fingerprints.iter()).map(|e| {
            let marker = e.value.fingerprint.marker;
            (e.value.identity.ino, marker.mtime.sec, e.last_seen)
        });
        let hashes = (data.hashes.iter())
            .map(|e| (e.value.identity.ino, e.value.marker.mtime.sec, e.last_seen));
        let mut entries: Vec<_> = fingerprints.chain(hashes).collect();
        entries.sort_unstable();
        entries
    }

    /// The files that a run saw, and when each last changed.
    fn current(files: &[(u64, i64)]) -> impl Fn(Identity, ContentMarker) -> Option<bool> + '_ {
        |file, known| {
            let found = files.iter().find(|(ino, _)| *ino == file.ino)?;
            Some(marker(found.1) == known)
        }
    }

    #[test]
    fn a_changed_file_replaces_its_entry() {
        for unchanged in [2, 3] {
            for changed in [1, 4] {
                let mut data = Data::default();
                let first = [(changed, 1), (unchanged, 1)];
                assert!(data.record(10, findings(&first, &[]), current(&first)));
                let second = [(changed, 2), (unchanged, 1)];
                assert!(data.record(20, findings(&second[..1], &[]), current(&second)));
                let mut expected = [(changed, 2, 20), (unchanged, 1, 10)];
                expected.sort_unstable();
                assert_eq!(entries(&data), expected);
            }
        }
    }

    #[test]
    fn a_file_has_one_entry() {
        let mut data = Data::default();
        let files = [(1, 1)];
        let read = |fingerprints, hashes| Findings {
            learned: Learned {
                fingerprints,
                hashes,
            },
            rejections: Vec::new(),
        };
        data.record(10, read(vec![fingerprint(1, 1)], vec![]), current(&files));
        data.record(20, read(vec![], vec![hashes(1, 1)]), current(&files));
        assert_eq!((data.fingerprints.len(), data.hashes.len()), (0, 1));
        data.record(30, read(vec![fingerprint(1, 1)], vec![]), current(&files));
        assert_eq!((data.fingerprints.len(), data.hashes.len()), (1, 0));
    }

    /// Not even if nothing was learned of it again.
    #[test]
    fn entries_of_changed_files_go() {
        let mut data = Data::default();
        let old = [(1, 1), (2, 1), (3, 1), (4, 1)];
        data.record(10, findings(&old, &[]), current(&old));
        // 3 and 4 weren't seen; 5 is new.
        let now = [(1, 2), (2, 2), (5, 1)];
        data.record(20, findings(&now[2..], &[]), current(&now));
        assert_eq!(entries(&data), [(3, 1, 10), (4, 1, 10), (5, 1, 20)]);
    }

    #[test]
    fn entries_live_while_their_files_do() {
        let mut data = Data::default();
        let half = MAX_AGE / 2;
        let all = [(1, 1), (2, 1), (3, 1), (4, 1)];
        data.record(0, findings(&all, &[]), current(&all));
        // The others are gone, or changed.
        let left = [(1, 1), (2, 1), (3, 2)];
        // Nothing learned and nothing past half its life: nothing to save.
        assert!(!data.record(half - 1, Findings::default(), current(&left)));
        assert_eq!(entries(&data), all.map(|(file, t)| (file, t, 0)));
        assert!(data.record(half, Findings::default(), current(&left)));
        assert_eq!(
            entries(&data),
            [(1, 1, half), (2, 1, half), (3, 1, 0), (4, 1, 0)]
        );
        let count = |now| (data.hints(now).files.len(), data.hints(now).hashes.len());
        assert_eq!((count(MAX_AGE - 1), count(MAX_AGE)), ((2, 2), (1, 1)));
        assert!(data.hints(MAX_AGE).files.contains_key(&identity(1)));
        // Expired entries were no hints, and don't come back.
        assert!(!data.record(half + MAX_AGE, Findings::default(), current(&all)));
    }

    #[test]
    fn a_rejection_outdates_what_paired_its_files() {
        let mut data = Data::default();
        let all = [(1, 1), (2, 1), (3, 1)];
        data.record(10, findings(&all, &[]), current(&all));
        let r = rejection(1, 2);
        // Even what this run learned.
        data.record(20, findings(&[(2, 1)], &[r, r]), current(&all));
        assert_eq!(entries(&data), [(3, 1, 10)]);
        let at = |last_seen| {
            [Seen {
                last_seen,
                value: r,
            }]
        };
        assert_eq!(data.rejections, at(20));
        assert_eq!(data.hints(20).rejections, [r]);
        // The same verdict again: one entry.
        data.record(30, findings(&[], &[r]), current(&all));
        assert_eq!(data.rejections, at(30));
        // It holds while both files are unchanged.
        data.record(40, findings(&[(1, 1)], &[]), current(&all));
        assert_eq!(data.rejections, at(30));
        let changed = [(1, 1), (2, 2)];
        data.record(50, findings(&[(3, 1)], &[]), current(&changed));
        assert_eq!(data.rejections, []);
    }
}

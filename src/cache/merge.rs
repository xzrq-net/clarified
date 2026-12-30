//! A run's hints in, what it learned back (docs/design.md "Cache"). Pure: no
//! I/O, so the bookkeeping rules are tested on the host.

use std::collections::{HashMap, HashSet};

use super::storage::now;
use super::{Cache, Data, Dated};
use crate::scan::{Cached, ContentMarker, Learned};
use crate::walk::Identity;

impl Cache {
    /// [`Data::record`], as of now.
    pub fn record(&mut self, learned: Learned) -> bool {
        self.data.record(now(), learned)
    }
}

impl Data {
    /// The entries not yet expired at time `now`.
    pub fn hints(&self, now: u64) -> Cached<'_> {
        fn live<T>(entries: &[Dated<T>], now: u64) -> impl Iterator<Item = &T> {
            (entries.iter())
                .filter(move |e| e.is_live(now))
                .map(|e| &e.value)
        }
        Cached {
            files: live(&self.fingerprints, now)
                .map(|f| (f.identity, f))
                .collect(),
            hashes: live(&self.hashes, now).map(|h| (h.identity, h)).collect(),
        }
    }

    /// Folds in what a run `learned`, at time `now`: it replaces its files'
    /// entries, of either kind. Returns whether anything is worth saving.
    ///
    /// Of a file whose block hashes were known in part, those are among the new ones, so
    /// all keep the old date.
    pub fn record(&mut self, now: u64, learned: Learned) -> bool {
        let Learned {
            fingerprints,
            hashes,
        } = learned;
        if fingerprints.is_empty() && hashes.is_empty() {
            return false;
        }
        let known: HashMap<(Identity, ContentMarker), u64> = (self.hashes.iter())
            .filter(|e| e.is_live(now))
            .map(|e| ((e.value.identity, e.value.marker), e.learned))
            .collect();
        let replaced: HashSet<Identity> = (fingerprints.iter().map(|f| f.identity))
            .chain(hashes.iter().map(|h| h.identity))
            .collect();
        (self.fingerprints).retain(|e| !replaced.contains(&e.value.identity));
        (self.hashes).retain(|e| !replaced.contains(&e.value.identity));
        (self.fingerprints).extend(fingerprints.into_iter().map(dated(now)));
        self.hashes.extend(hashes.into_iter().map(|h| {
            let learned = known.get(&(h.identity, h.marker)).copied();
            dated(learned.unwrap_or(now))(h)
        }));
        true
    }
}

fn dated<T>(now: u64) -> impl Fn(T) -> Dated<T> {
    move |value| Dated {
        learned: now,
        value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{FileFingerprint, FileHashes, MAX_AGE};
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

    /// Files with odd numbers were fingerprinted, the others' block hashes read.
    fn learned(files: &[(u64, i64)]) -> Learned {
        let of = |odd| (files.iter().copied()).filter(move |(ino, _)| (ino % 2 == 1) == odd);
        Learned {
            fingerprints: of(true).map(|(i, t)| fingerprint(i, t)).collect(),
            hashes: of(false).map(|(i, t)| hashes(i, t)).collect(),
        }
    }

    /// (file, last changed, when learned) of the fingerprints and block hashes.
    fn entries(data: &Data) -> Vec<(u64, i64, u64)> {
        let fingerprints = (data.fingerprints.iter()).map(|e| {
            let marker = e.value.fingerprint.marker;
            (e.value.identity.ino, marker.mtime.sec, e.learned)
        });
        let hashes = (data.hashes.iter())
            .map(|e| (e.value.identity.ino, e.value.marker.mtime.sec, e.learned));
        let mut entries: Vec<_> = fingerprints.chain(hashes).collect();
        entries.sort_unstable();
        entries
    }

    #[test]
    fn a_changed_file_replaces_its_entry() {
        for unchanged in [2, 3] {
            for changed in [1, 4] {
                let mut data = Data::default();
                assert!(data.record(10, learned(&[(changed, 1), (unchanged, 1)])));
                assert!(data.record(20, learned(&[(changed, 2)])));
                let mut expected = [(changed, 2, 20), (unchanged, 1, 10)];
                expected.sort_unstable();
                assert_eq!(entries(&data), expected);
            }
        }
    }

    #[test]
    fn a_file_has_one_entry() {
        let mut data = Data::default();
        let read = |fingerprints, hashes| Learned {
            fingerprints,
            hashes,
        };
        data.record(10, read(vec![fingerprint(1, 1)], vec![]));
        data.record(20, read(vec![], vec![hashes(1, 1)]));
        assert_eq!((data.fingerprints.len(), data.hashes.len()), (0, 1));
        data.record(30, read(vec![fingerprint(1, 1)], vec![]));
        assert_eq!((data.fingerprints.len(), data.hashes.len()), (1, 0));
    }

    /// However much they are used.
    #[test]
    fn entries_last_from_when_they_were_learned() {
        let mut data = Data::default();
        data.record(0, learned(&[(1, 1), (2, 1)]));
        assert!(!data.record(MAX_AGE - 1, Learned::default()));
        assert_eq!(entries(&data), [(1, 1, 0), (2, 1, 0)]);
        let count = |now| (data.hints(now).files.len(), data.hints(now).hashes.len());
        assert_eq!((count(MAX_AGE - 1), count(MAX_AGE)), ((1, 1), (0, 0)));
    }

    /// More block hashes of the same file don't renew those there were, unless they had
    /// expired, so that all were read again.
    #[test]
    fn more_hashes_of_a_file_keep_its_date() {
        let mut data = Data::default();
        data.record(10, learned(&[(2, 1)]));
        data.record(20, learned(&[(2, 1)]));
        assert_eq!(entries(&data), [(2, 1, 10)]);
        data.record(10 + MAX_AGE, learned(&[(2, 1)]));
        assert_eq!(entries(&data), [(2, 1, 10 + MAX_AGE)]);
        // A clock set back.
        data.record(30, learned(&[(2, 1)]));
        assert_eq!(entries(&data), [(2, 1, 30)]);
    }
}

//! A run's hints in, its findings back (docs/design.md "Cache"). Pure: no
//! I/O, so the bookkeeping rules are tested on the host.

use std::collections::{HashMap, HashSet};

use super::storage::now;
use super::{Cache, Data, FileFingerprint, FileHashes, MAX_AGE, Seen};
use crate::apply::Rejection;
use crate::scan::{Cached, ContentMarker};
use crate::walk::Identity;

/// What a run learned that the cache didn't have.
#[derive(Clone, Debug, Default)]
pub struct Findings {
    pub fingerprints: Vec<FileFingerprint>,
    pub hashes: Vec<FileHashes>,
    /// The kernel said these ranges differ.
    pub rejections: Vec<Rejection>,
}

impl Cache {
    /// [`Data::record`], as of now.
    pub fn record(&mut self, findings: Findings, exists: impl Fn(Identity) -> bool) -> bool {
        self.data.record(now(), findings, exists)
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

    /// Folds in a run's findings at time `now`. `exists`: whether the run saw
    /// the file. Returns whether anything is worth saving.
    ///
    /// - A finding replaces its file's entry.
    /// - A rejection goes once either file is found changed (a marker never
    ///   comes back: ctime only moves on).
    /// - A new rejection drops what is known of both its files: whatever
    ///   paired them was wrong or outdated, so the next run looks afresh.
    /// - Entries of files that still exist are renewed.
    pub fn record(
        &mut self,
        now: u64,
        findings: Findings,
        exists: impl Fn(Identity) -> bool,
    ) -> bool {
        let Findings {
            fingerprints,
            hashes,
            rejections,
        } = findings;
        let renewed = renew(&mut self.fingerprints, now, |f| exists(f.identity))
            | renew(&mut self.hashes, now, |h| exists(h.identity))
            | renew(&mut self.rejections, now, |r| {
                exists(r.src) && exists(r.dst)
            });
        if fingerprints.is_empty() && hashes.is_empty() && rejections.is_empty() {
            return renewed;
        }

        let markers: HashMap<Identity, ContentMarker> = (fingerprints.iter())
            .map(|f| (f.identity, f.fingerprint.marker))
            .chain(hashes.iter().map(|h| (h.identity, h.marker)))
            .collect();
        let changed = |file, marker| markers.get(&file).is_some_and(|&m| m != marker);
        let refuted: HashSet<Identity> = (rejections.iter()).flat_map(|r| [r.src, r.dst]).collect();

        let mut new: HashSet<Rejection> = rejections.iter().copied().collect();
        self.rejections.retain(|Seen { value: r, .. }| {
            !changed(r.src, r.src_marker) && !changed(r.dst, r.dst_marker) && !new.contains(r)
        });
        // Once each, should a run find one twice.
        let rejections = rejections.into_iter().filter(|r| new.remove(r));
        self.rejections.extend(rejections.map(seen(now)));

        let found: HashSet<Identity> = fingerprints.iter().map(|f| f.identity).collect();
        (self.fingerprints).retain(|Seen { value: f, .. }| {
            !found.contains(&f.identity) && !refuted.contains(&f.identity)
        });
        let fingerprints = (fingerprints.into_iter()).filter(|f| !refuted.contains(&f.identity));
        self.fingerprints.extend(fingerprints.map(seen(now)));

        let found: HashSet<Identity> = hashes.iter().map(|h| h.identity).collect();
        self.hashes.retain(|Seen { value: h, .. }| {
            !found.contains(&h.identity)
                && !refuted.contains(&h.identity)
                && !changed(h.identity, h.marker)
        });
        let hashes = (hashes.into_iter()).filter(|h| !refuted.contains(&h.identity));
        self.hashes.extend(hashes.map(seen(now)));
        true
    }
}

fn seen<T>(now: u64) -> impl Fn(T) -> Seen<T> {
    move |value| Seen {
        last_seen: now,
        value,
    }
}

/// Dates entries past half their life now, if their files exist. Whether
/// there were any. Not expired ones: the run didn't use them.
fn renew<T>(entries: &mut [Seen<T>], now: u64, exists: impl Fn(&T) -> bool) -> bool {
    let mut renewed = false;
    for entry in entries {
        let age = now.saturating_sub(entry.last_seen);
        if (MAX_AGE / 2..MAX_AGE).contains(&age) && exists(&entry.value) {
            entry.last_seen = now;
            renewed = true;
        }
    }
    renewed
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn findings(files: &[(u64, i64)], rejections: &[Rejection]) -> Findings {
        Findings {
            fingerprints: files.iter().map(|&(i, t)| fingerprint(i, t)).collect(),
            hashes: files.iter().map(|&(i, t)| hashes(i, t)).collect(),
            rejections: rejections.to_vec(),
        }
    }

    /// (file, last changed, last seen) of the fingerprints, which the block
    /// hashes must match.
    fn entries(data: &Data) -> Vec<(u64, i64, u64)> {
        let fingerprints: Vec<_> = (data.fingerprints.iter())
            .map(|e| {
                let marker = e.value.fingerprint.marker;
                (e.value.identity.ino, marker.mtime.sec, e.last_seen)
            })
            .collect();
        let hashes: Vec<_> = (data.hashes.iter())
            .map(|e| (e.value.identity.ino, e.value.marker.mtime.sec, e.last_seen))
            .collect();
        assert_eq!(fingerprints, hashes);
        fingerprints
    }

    #[test]
    fn a_changed_file_replaces_its_entry() {
        let mut data = Data::default();
        assert!(data.record(10, findings(&[(1, 1), (2, 1)], &[]), |_| true));
        assert!(data.record(20, findings(&[(1, 2)], &[]), |_| true));
        assert_eq!(entries(&data), [(2, 1, 10), (1, 2, 20)]);
    }

    #[test]
    fn entries_live_while_their_files_do() {
        let mut data = Data::default();
        let half = MAX_AGE / 2;
        data.record(0, findings(&[(1, 1), (2, 1)], &[]), |_| true);
        let first_exists = |file: Identity| file.ino == 1;
        // Nothing learned and nothing past half its life: nothing to save.
        assert!(!data.record(half - 1, Findings::default(), first_exists));
        assert_eq!(entries(&data), [(1, 1, 0), (2, 1, 0)]);
        assert!(data.record(half, Findings::default(), first_exists));
        assert_eq!(entries(&data), [(1, 1, half), (2, 1, 0)]);
        assert_eq!(data.hints(MAX_AGE - 1).files.len(), 2);
        let hints = data.hints(MAX_AGE);
        assert_eq!((hints.files.len(), hints.hashes.len()), (1, 1));
        assert!(hints.files.contains_key(&identity(1)));
        // Expired entries were no hints, and don't come back.
        assert!(!data.record(half + MAX_AGE, Findings::default(), |_| true));
    }

    #[test]
    fn a_rejection_outdates_what_paired_its_files() {
        let mut data = Data::default();
        data.record(10, findings(&[(1, 1), (2, 1), (3, 1)], &[]), |_| true);
        let r = rejection(1, 2);
        // Even what this run learned.
        data.record(20, findings(&[(2, 1)], &[r, r]), |_| true);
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
        data.record(30, findings(&[], &[r]), |_| true);
        assert_eq!(data.rejections, at(30));
        // It holds while both files are unchanged.
        data.record(40, findings(&[(1, 1)], &[]), |_| true);
        assert_eq!(data.rejections, at(30));
        data.record(50, findings(&[(2, 2)], &[]), |_| true);
        assert_eq!(data.rejections, []);
    }
}

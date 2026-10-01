//! A run's hints in, its observations back (docs/design.md "Cache"). Pure:
//! no I/O, so the bookkeeping rules are tested on the host.

use std::collections::HashMap;

use super::{Cache, Data, FileFingerprint, Seen};
use crate::apply::Rejection;
use crate::scan::{Cached, ContentMarker, Digest, Fingerprint};
use crate::walk::Identity;

/// One file as a run established it: its fingerprint, and its confirmation
/// digest under the cache's key if the run had it (taken or reused).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub identity: Identity,
    pub fingerprint: Fingerprint,
    pub confirmed: Option<Digest>,
}

impl Cache {
    /// What a scan may use: this cache's own files (to leave alone) and its
    /// hints, with the confirm key their digests are under.
    pub fn hints(&self) -> Cached {
        Cached {
            own_files: self.files().collect(),
            ..self.data.hints()
        }
    }
}

impl Data {
    /// The hints, without the cache's own files. Of several fingerprints of
    /// one identity (which only a damaged writer leaves), the latest seen.
    pub fn hints(&self) -> Cached {
        Cached {
            own_files: Vec::new(),
            files: latest(&self.fingerprints)
                .into_iter()
                .map(|(identity, seen)| (identity, seen.value))
                .collect(),
            rejections: self.rejections.iter().map(|r| r.value).collect(),
            confirm_key: Some(self.confirm_key),
        }
    }

    /// Folds in what a run established at time `now`:
    ///
    /// - each `observed` file's fingerprint replaces its identity's entry,
    ///   seen now; a confirmation digest is kept if the run didn't take one
    ///   and the fingerprint (marker included) is unchanged;
    /// - a rejection is seen now when both its files were observed with its
    ///   markers, and dropped when either was observed with another marker
    ///   (a marker never comes back: ctime only moves on);
    /// - each new `rejection` (kernel `DIFFERS`) is added, seen now, and the
    ///   fingerprints of both its files are dropped: the hints that paired
    ///   them were wrong or outdated, so the next run derives them afresh.
    ///
    /// Entries not observed keep their `last_seen`, so they expire 30 days
    /// after a run last established them.
    pub fn record(&mut self, now: u64, observed: &[Observed], rejections: &[Rejection]) {
        let mut files = latest(&self.fingerprints);
        let markers: HashMap<Identity, ContentMarker> = (observed.iter())
            .map(|o| (o.identity, o.fingerprint.marker))
            .collect();
        for o in observed {
            let kept = (files.get(&o.identity))
                .filter(|old| old.value.fingerprint == o.fingerprint)
                .and_then(|old| old.value.confirmed);
            let value = FileFingerprint {
                identity: o.identity,
                fingerprint: o.fingerprint,
                confirmed: o.confirmed.or(kept),
            };
            files.insert(
                o.identity,
                Seen {
                    last_seen: now,
                    value,
                },
            );
        }

        let mut kept_rejections = Vec::with_capacity(self.rejections.len() + rejections.len());
        for mut entry in std::mem::take(&mut self.rejections) {
            let r = entry.value;
            let src = markers.get(&r.src);
            let dst = markers.get(&r.dst);
            if src.is_some_and(|&m| m != r.src_marker) || dst.is_some_and(|&m| m != r.dst_marker) {
                continue;
            }
            if src.is_some() && dst.is_some() {
                entry.last_seen = now;
            }
            if !rejections.contains(&r) {
                kept_rejections.push(entry);
            }
        }
        for &r in rejections {
            files.remove(&r.src);
            files.remove(&r.dst);
            if !kept_rejections.iter().any(|e| e.value == r) {
                kept_rejections.push(Seen {
                    last_seen: now,
                    value: r,
                });
            }
        }
        self.rejections = kept_rejections;
        let mut fingerprints: Vec<_> = files.into_values().collect();
        fingerprints.sort_by_key(|f| f.value.identity);
        self.fingerprints = fingerprints;
    }
}

/// Fingerprints by identity; the latest seen of duplicates.
fn latest(entries: &[Seen<FileFingerprint>]) -> HashMap<Identity, Seen<FileFingerprint>> {
    let mut files: HashMap<Identity, Seen<FileFingerprint>> = HashMap::new();
    for &entry in entries {
        let slot = files.entry(entry.value.identity).or_insert(entry);
        if entry.last_seen > slot.last_seen {
            *slot = entry;
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::ConfirmKey;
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

    fn observed(ino: u64, t: i64, confirmed: Option<u8>) -> Observed {
        Observed {
            identity: identity(ino),
            fingerprint: Fingerprint {
                marker: marker(t),
                nodatasum: false,
                digest: Digest([ino as u8; 32]),
            },
            confirmed: confirmed.map(|b| Digest([b; 32])),
        }
    }

    fn rejection(src: u64, src_t: i64, dst: u64, dst_t: i64) -> Rejection {
        Rejection {
            src: identity(src),
            src_marker: marker(src_t),
            src_offset: 0,
            dst: identity(dst),
            dst_marker: marker(dst_t),
            dst_offset: 0,
            len: 8192,
        }
    }

    fn empty() -> Data {
        Data {
            confirm_key: ConfirmKey([7; 32]),
            fingerprints: Vec::new(),
            rejections: Vec::new(),
        }
    }

    fn entry(data: &Data, ino: u64) -> Option<Seen<FileFingerprint>> {
        (data.fingerprints.iter())
            .find(|f| f.value.identity == identity(ino))
            .copied()
    }

    #[test]
    fn observations_replace_entries_and_keep_unchanged_confirmations() {
        let mut data = empty();
        data.record(10, &[observed(1, 1, Some(9)), observed(2, 1, None)], &[]);
        assert_eq!(data.fingerprints.len(), 2);
        // Unchanged, unconfirmed this time: the digest stays, seen anew.
        data.record(20, &[observed(1, 1, None)], &[]);
        let one = entry(&data, 1).unwrap();
        assert_eq!(
            (one.last_seen, one.value.confirmed),
            (20, Some(Digest([9; 32])))
        );
        // Not observed: last_seen stays (it expires on its own schedule).
        assert_eq!(entry(&data, 2).unwrap().last_seen, 10);
        // Changed: the old digest no longer describes it.
        data.record(30, &[observed(1, 2, None)], &[]);
        let one = entry(&data, 1).unwrap();
        assert_eq!(one.value.fingerprint.marker, marker(2));
        assert_eq!(one.value.confirmed, None);
        // Hints carry the key the digests are under, one entry per file.
        let hints = data.hints();
        assert_eq!(hints.confirm_key, Some(ConfirmKey([7; 32])));
        assert_eq!(hints.files.len(), 2);
    }

    #[test]
    fn duplicate_identities_resolve_to_the_latest() {
        let mut data = empty();
        let old = observed(1, 1, None);
        for (last_seen, t) in [(5, 1), (9, 2), (7, 3)] {
            data.fingerprints.push(Seen {
                last_seen,
                value: FileFingerprint {
                    identity: old.identity,
                    fingerprint: Fingerprint {
                        marker: marker(t),
                        ..old.fingerprint
                    },
                    confirmed: None,
                },
            });
        }
        let hints = data.hints();
        assert_eq!(hints.files[&identity(1)].fingerprint.marker, marker(2));
        data.record(10, &[], &[]);
        assert_eq!(data.fingerprints.len(), 1);
    }

    #[test]
    fn rejections_drop_the_hints_that_paired_their_files() {
        let mut data = empty();
        data.record(10, &[observed(1, 1, Some(1)), observed(2, 1, Some(1))], &[]);
        let r = rejection(1, 1, 2, 1);
        data.record(
            20,
            &[observed(1, 1, Some(1)), observed(2, 1, Some(1))],
            &[r],
        );
        assert!(data.fingerprints.is_empty());
        assert_eq!(
            data.rejections,
            [Seen {
                last_seen: 20,
                value: r
            }]
        );
        // Recorded again (the same verdict): one entry, seen anew.
        data.record(25, &[], &[r]);
        assert_eq!(
            data.rejections,
            [Seen {
                last_seen: 25,
                value: r
            }]
        );
    }

    #[test]
    fn rejections_live_while_both_markers_hold() {
        let mut data = empty();
        let r = rejection(1, 1, 2, 1);
        data.record(10, &[], &[r]);
        // Only one side observed: unchanged, but not seen.
        data.record(20, &[observed(1, 1, None)], &[]);
        assert_eq!(data.rejections[0].last_seen, 10);
        // Both observed unchanged: seen.
        data.record(30, &[observed(1, 1, None), observed(2, 1, None)], &[]);
        assert_eq!(data.rejections[0].last_seen, 30);
        // Either side changed: it can never apply again.
        data.record(40, &[observed(2, 2, None)], &[]);
        assert!(data.rejections.is_empty());
    }
}

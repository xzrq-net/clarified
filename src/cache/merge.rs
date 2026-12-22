//! A run's hints in, its findings back (docs/design.md "Cache"). Pure: no
//! I/O, so the bookkeeping rules are tested on the host.
//!
//! A hint lives 30 days ([`MAX_AGE`]) from when a run last *derived* it:
//! read a file to fingerprint or confirm it, or recorded a kernel verdict.
//! Using a hint never renews it. So a wrong hint that no kernel compare
//! contradicts (one that keeps equal files apart) is gone within 30 days,
//! and a pair the kernel rejected is tried again once that long after.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{Cache, Data, FileFingerprint, FileHashes, MAX_AGE, RangeDigest, Seen};
use crate::apply::Rejection;
use crate::scan::{Cached, ContentMarker, Digest, Fingerprint};
use crate::walk::Identity;

/// One file's block hashes as a run established them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedHashes {
    pub value: FileHashes,
    /// The run read every one of them, taking none from the cache.
    pub derived: bool,
}

/// One file's fingerprint as a run established it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub identity: Identity,
    pub fingerprint: Fingerprint,
    /// The run derived the fingerprint itself, rather than taking a cached
    /// hint ([`crate::scan::Scan::hinted`]).
    pub derived: bool,
    /// A confirmation digest the run derived under the cache's key.
    pub confirmed: Option<Digest>,
}

impl Cache {
    /// What a scan may use: this cache's own files (to leave alone) and its
    /// unexpired hints, with the confirm key their digests are under.
    pub fn hints(&self) -> Cached<'_> {
        // A clock before 1970 keeps every hint; saving then fails anyway.
        let now = (SystemTime::now().duration_since(UNIX_EPOCH)).map_or(0, |d| d.as_secs());
        Cached {
            own_files: self.files().collect(),
            ..self.data.hints(now)
        }
    }
}

/// Whether a record last derived at `last_seen` is still a hint at `now`
/// (the same rule as expiry on save).
fn live(now: u64, last_seen: u64) -> bool {
    now.saturating_sub(last_seen) < MAX_AGE
}

impl Data {
    /// The hints at time `now`, without the cache's own files: records not
    /// yet expired and, of several fingerprints of one identity (which only
    /// a damaged writer leaves), the latest.
    pub fn hints(&self, now: u64) -> Cached<'_> {
        Cached {
            own_files: Vec::new(),
            files: latest(&self.fingerprints, |f| f.identity)
                .into_iter()
                .map(|(identity, index)| (identity, &self.fingerprints[index]))
                .filter(|(_, seen)| live(now, seen.last_seen))
                .map(|(identity, seen)| (identity, &seen.value))
                .collect(),
            rejections: (self.rejections.iter())
                .filter(|r| live(now, r.last_seen))
                .map(|r| r.value)
                .collect(),
            ranges: latest(&self.ranges, |r| (r.identity, r.offset, r.len))
                .into_iter()
                .map(|(key, index)| (key, &self.ranges[index]))
                .filter(|(_, seen)| live(now, seen.last_seen))
                .map(|(key, seen)| (key, (seen.value.marker, seen.value.digest)))
                .collect(),
            hashes: latest(&self.hashes, |h| h.identity)
                .into_iter()
                .map(|(identity, index)| (identity, &self.hashes[index]))
                .filter(|(_, seen)| live(now, seen.last_seen))
                .map(|(identity, seen)| (identity, &seen.value))
                .collect(),
            confirm_key: Some(self.confirm_key),
        }
    }

    /// Folds in what a run established at time `now`:
    ///
    /// - a fingerprint the run derived replaces its identity's entry, dated
    ///   now, with the confirmation digest the run derived, if any;
    /// - a fingerprint the run took from the entry keeps the entry and its
    ///   date; a confirmation digest the run derived is added to it;
    /// - a rejection is dropped once either of its files is observed with
    ///   another marker (a marker never comes back: ctime only moves on);
    /// - each new `rejection` (kernel `DIFFERS`) is added, dated now, and
    ///   the fingerprints of both its files are dropped: the hints that
    ///   paired them were wrong or outdated, so the next run derives them
    ///   afresh.
    pub fn record(
        &mut self,
        now: u64,
        observed: &[Observed],
        ranges: &[RangeDigest],
        hashes: &[ObservedHashes],
        rejections: &[Rejection],
    ) {
        let mut files: HashMap<_, _> = latest(&self.fingerprints, |f| f.identity)
            .into_iter()
            .map(|(identity, index)| (identity, self.fingerprints[index]))
            .collect();
        let markers: HashMap<Identity, ContentMarker> = (observed.iter())
            .map(|o| (o.identity, o.fingerprint.marker))
            .chain(ranges.iter().map(|r| (r.identity, r.marker)))
            .chain(hashes.iter().map(|h| (h.value.identity, h.value.marker)))
            .collect();
        for o in observed {
            let entry = if o.derived {
                Seen {
                    last_seen: now,
                    value: FileFingerprint {
                        identity: o.identity,
                        fingerprint: o.fingerprint,
                        confirmed: o.confirmed,
                    },
                }
            } else {
                // A hint taken from another file laid out the same way has no
                // entry of this file's to keep, and doesn't make one.
                let Some(&old) =
                    (files.get(&o.identity)).filter(|old| old.value.fingerprint == o.fingerprint)
                else {
                    continue;
                };
                let confirmed = o.confirmed.or(old.value.confirmed);
                Seen {
                    value: FileFingerprint {
                        confirmed,
                        ..old.value
                    },
                    ..old
                }
            };
            files.insert(o.identity, entry);
        }

        let mut new_rejections: HashSet<Rejection> = rejections.iter().copied().collect();
        let mut kept_rejections = Vec::with_capacity(self.rejections.len() + rejections.len());
        for entry in std::mem::take(&mut self.rejections) {
            let r = entry.value;
            let changed = |identity, marker| markers.get(&identity).is_some_and(|&m| m != marker);
            if changed(r.src, r.src_marker) || changed(r.dst, r.dst_marker) {
                continue;
            }
            if !new_rejections.contains(&r) {
                kept_rejections.push(entry);
            }
        }
        for &r in rejections {
            files.remove(&r.src);
            files.remove(&r.dst);
            // Once each, should `rejections` repeat one.
            if new_rejections.remove(&r) {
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

        // Range digests: those a run derived replace their range's entry,
        // dated now; an entry of a file now seen with another marker, or in
        // a new rejection, goes, as its fingerprint does.
        let rejected: HashSet<Identity> =
            (rejections.iter()).flat_map(|r| [r.src, r.dst]).collect();
        let mut kept: HashMap<(Identity, u64, u64), Seen<RangeDigest>> = HashMap::new();
        for entry in std::mem::take(&mut self.ranges) {
            let v = entry.value;
            let changed = markers.get(&v.identity).is_some_and(|&m| m != v.marker);
            if changed || rejected.contains(&v.identity) {
                continue;
            }
            let slot = kept.entry((v.identity, v.offset, v.len)).or_insert(entry);
            if entry.last_seen > slot.last_seen {
                *slot = entry;
            }
        }
        for &value in ranges {
            if rejected.contains(&value.identity) {
                continue;
            }
            let key = (value.identity, value.offset, value.len);
            kept.insert(
                key,
                Seen {
                    last_seen: now,
                    value,
                },
            );
        }
        let mut ranges: Vec<_> = kept.into_values().collect();
        ranges.sort_by_key(|r| (r.value.identity, r.value.offset, r.value.len));
        self.ranges = ranges;

        // Block hashes likewise, one entry per identity. A set the run
        // read entirely is dated now; one it completed from the cached entry
        // keeps that entry's date (using a hint never renews it), and is
        // dropped with it.
        let mut kept: HashMap<Identity, Seen<FileHashes>> = HashMap::new();
        for entry in std::mem::take(&mut self.hashes) {
            let v = &entry.value;
            let changed = markers.get(&v.identity).is_some_and(|&m| m != v.marker);
            if changed || rejected.contains(&v.identity) {
                continue;
            }
            match kept.get(&v.identity) {
                Some(slot) if slot.last_seen >= entry.last_seen => {}
                _ => {
                    kept.insert(v.identity, entry);
                }
            }
        }
        for observed in hashes {
            let identity = observed.value.identity;
            if rejected.contains(&identity) {
                continue;
            }
            let last_seen = if observed.derived {
                now
            } else {
                match kept.get(&identity) {
                    Some(old) => old.last_seen,
                    None => continue,
                }
            };
            let value = observed.value.clone();
            kept.insert(identity, Seen { last_seen, value });
        }
        let mut hashes: Vec<_> = kept.into_values().collect();
        hashes.sort_by_key(|h| h.value.identity);
        self.hashes = hashes;
    }
}

/// Indexes fingerprints in place by identity; the latest seen of duplicates.
/// Per key, the index of its latest entry (the first of equally late
/// ones): only a damaged writer leaves several, and every use of the cache
/// resolves them alike.
fn latest<T, K: std::hash::Hash + Eq>(
    entries: &[Seen<T>],
    key: impl Fn(&T) -> K,
) -> HashMap<K, usize> {
    let mut latest = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let slot = latest.entry(key(&entry.value)).or_insert(index);
        if entry.last_seen > entries[*slot].last_seen {
            *slot = index;
        }
    }
    latest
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

    /// File `ino` at marker time `t`, its fingerprint derived by the run
    /// (or a hint), with a confirmation digest of bytes `confirmed`.
    fn seen(ino: u64, t: i64, derived: bool, confirmed: Option<u8>) -> Observed {
        Observed {
            identity: identity(ino),
            fingerprint: Fingerprint {
                marker: marker(t),
                nodatasum: false,
                digest: Digest([ino as u8; 32]),
            },
            derived,
            confirmed: confirmed.map(|b| Digest([b; 32])),
        }
    }

    fn derived(ino: u64, t: i64, confirmed: Option<u8>) -> Observed {
        seen(ino, t, true, confirmed)
    }

    fn hinted(ino: u64, t: i64, confirmed: Option<u8>) -> Observed {
        seen(ino, t, false, confirmed)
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
            sampling: None,
            superseded_policy: None,
            fingerprints: Vec::new(),
            rejections: Vec::new(),
            ranges: Vec::new(),
            hashes: Vec::new(),
            dropped_derived: false,
        }
    }

    fn entry(data: &Data, ino: u64) -> Option<Seen<FileFingerprint>> {
        (data.fingerprints.iter())
            .find(|f| f.value.identity == identity(ino))
            .copied()
    }

    #[test]
    fn only_deriving_a_hint_renews_it() {
        let mut data = empty();
        data.record(
            10,
            &[derived(1, 1, None), derived(2, 1, None)],
            &[],
            &[],
            &[],
        );
        // Used as a hint, then confirmed by reading: dated as derived.
        data.record(20, &[hinted(1, 1, Some(9))], &[], &[], &[]);
        let one = entry(&data, 1).unwrap();
        assert_eq!(
            (one.last_seen, one.value.confirmed),
            (10, Some(Digest([9; 32])))
        );
        // Both used as hints: nothing renewed, the digest kept.
        data.record(30, &[hinted(1, 1, None), hinted(2, 1, None)], &[], &[], &[]);
        assert_eq!(entry(&data, 1).unwrap(), one);
        assert_eq!(entry(&data, 2).unwrap().last_seen, 10);
        // So they stop being hints 30 days after they were derived.
        assert_eq!(data.hints(10 + MAX_AGE - 1).files.len(), 2);
        assert!(data.hints(10 + MAX_AGE).files.is_empty());
        // Derived again, unchanged: renewed, but a digest isn't carried
        // over to a fingerprint that was read anew.
        data.record(40, &[derived(1, 1, None)], &[], &[], &[]);
        let one = entry(&data, 1).unwrap();
        assert_eq!((one.last_seen, one.value.confirmed), (40, None));
        // Changed: replaced.
        data.record(50, &[derived(1, 2, Some(3))], &[], &[], &[]);
        let one = entry(&data, 1).unwrap();
        assert_eq!(one.value.fingerprint.marker, marker(2));
        assert_eq!(one.value.confirmed, Some(Digest([3; 32])));
        // A hint from another file laid out the same way makes no entry.
        data.record(60, &[hinted(3, 1, Some(4))], &[], &[], &[]);
        assert_eq!(entry(&data, 3), None);
        let hints = data.hints(60);
        assert_eq!(hints.confirm_key, Some(ConfirmKey([7; 32])));
        assert_eq!(hints.files.len(), 2);
    }

    #[test]
    fn duplicate_identities_resolve_to_the_latest() {
        let mut data = empty();
        let old = derived(1, 1, None);
        for (last_seen, t) in [(5, 1), (9, 2), (7, 3), (9, 4)] {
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
        let hints = data.hints(10);
        assert_eq!(hints.files[&identity(1)].fingerprint.marker, marker(2));
        assert!(std::ptr::eq(
            hints.files[&identity(1)],
            &data.fingerprints[1].value
        ));
        assert_eq!(data.hints(9 + MAX_AGE - 1).files.len(), 1);
        assert!(data.hints(9 + MAX_AGE).files.is_empty());
        data.record(10, &[], &[], &[], &[]);
        assert_eq!(data.fingerprints.len(), 1);
    }

    #[test]
    fn rejections_drop_the_hints_that_paired_their_files() {
        let mut data = empty();
        data.record(
            10,
            &[derived(1, 1, Some(1)), derived(2, 1, Some(1))],
            &[],
            &[],
            &[],
        );
        let r = rejection(1, 1, 2, 1);
        data.record(
            20,
            &[hinted(1, 1, None), hinted(2, 1, None)],
            &[],
            &[],
            &[r],
        );
        assert!(data.fingerprints.is_empty());
        let at = |last_seen| {
            [Seen {
                last_seen,
                value: r,
            }]
        };
        assert_eq!(data.rejections, at(20));
        // Recorded again (the same verdict, once it had expired): one entry,
        // dated anew.
        data.record(25, &[], &[], &[], &[r]);
        assert_eq!(data.rejections, at(25));
    }

    #[test]
    fn rejections_hold_while_both_markers_do_for_30_days() {
        let mut data = empty();
        let r = rejection(1, 1, 2, 1);
        data.record(10, &[], &[], &[], &[r]);
        // Both observed unchanged: kept, not renewed, so the pair is tried
        // again once 30 days after the verdict.
        data.record(
            30,
            &[derived(1, 1, None), derived(2, 1, None)],
            &[],
            &[],
            &[],
        );
        assert_eq!(data.rejections[0].last_seen, 10);
        assert_eq!(data.hints(10 + MAX_AGE - 1).rejections, [r]);
        assert!(data.hints(10 + MAX_AGE).rejections.is_empty());
        // Either side changed: it can never apply again.
        data.record(40, &[hinted(2, 2, None)], &[], &[], &[]);
        assert!(data.rejections.is_empty());
    }

    #[test]
    fn range_digests_follow_their_files_markers() {
        let range = |ino, t, offset| RangeDigest {
            identity: identity(ino),
            marker: marker(t),
            offset,
            len: 4096,
            digest: Digest([ino as u8; 32]),
        };
        let mut data = empty();
        data.record(10, &[], &[range(1, 1, 0), range(2, 1, 0)], &[], &[]);
        assert_eq!(data.ranges.len(), 2);
        assert_eq!(data.hints(10).ranges.len(), 2);
        // Derived again: renewed. Not derived: kept, not renewed.
        data.record(20, &[], &[range(1, 1, 0)], &[], &[]);
        let at = |data: &Data, ino| {
            (data.ranges.iter())
                .find(|r| r.value.identity == identity(ino))
                .map(|r| r.last_seen)
        };
        assert_eq!((at(&data, 1), at(&data, 2)), (Some(20), Some(10)));
        // File 1 seen with another marker: its old range goes; a rejection
        // drops file 2's.
        data.record(
            30,
            &[derived(1, 2, None)],
            &[],
            &[],
            &[rejection(2, 1, 3, 1)],
        );
        assert_eq!((at(&data, 1), at(&data, 2)), (None, None));
        assert!(data.hints(30 + MAX_AGE).ranges.is_empty());
    }

    #[test]
    fn block_hashes_follow_their_files_markers_and_are_not_renewed_by_use() {
        use crate::csum::Checksum;
        use crate::scan::BlockHashes;
        let observed = |ino, t, derived| {
            let mut blocks = BlockHashes::default();
            blocks.push(7, Checksum::from_stored(&[ino as u8; 4]));
            let value = FileHashes {
                identity: identity(ino),
                marker: marker(t),
                nodatasum: false,
                hashes: blocks,
            };
            ObservedHashes { value, derived }
        };
        let hashes = |ino, t| observed(ino, t, true);
        let at = |data: &Data, ino| {
            (data.hashes.iter())
                .find(|h| h.value.identity == identity(ino))
                .map(|h| (h.last_seen, h.value.marker))
        };
        let mut data = empty();
        data.record(10, &[], &[], &[hashes(1, 1), hashes(2, 1)], &[]);
        assert_eq!(data.hints(10).hashes.len(), 2);
        // Read again (changed): replaced, dated now. Used as hints only:
        // nothing recorded, so not renewed, and gone 30 days after.
        data.record(20, &[], &[], &[hashes(1, 2)], &[]);
        assert_eq!(at(&data, 1), Some((20, marker(2))));
        assert_eq!(at(&data, 2), Some((10, marker(1))));
        // Rebuilt partly from cached hashes: as old as the entry it came
        // from, not renewed; without such an entry, nothing to record.
        data.record(
            25,
            &[],
            &[],
            &[observed(2, 1, false), observed(3, 1, false)],
            &[],
        );
        assert_eq!(at(&data, 2), Some((10, marker(1))));
        assert_eq!(at(&data, 3), None);
        assert!(
            data.hints(10 + MAX_AGE)
                .hashes
                .keys()
                .all(|i| *i == identity(1))
        );
        // A rejection drops them, as it does fingerprints.
        data.record(30, &[], &[], &[], &[rejection(1, 2, 2, 1)]);
        assert_eq!((at(&data, 1), at(&data, 2)), (None, None));
    }
}

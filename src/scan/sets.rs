//! Whole-file nomination, one candidate set at a time (passes 2 to 4 of
//! [`super`]'s docs). A set needs nothing of another's, so several threads
//! work on one each.

use std::collections::{BTreeMap, HashMap};
use std::os::fd::AsFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::Advice;

use super::files::{Files, amplified};
use super::fingerprint::{Blocks, Stop};
use super::layout::{self, Layout};
use super::partial::LongSurvey;
use super::{
    BlockHashes, Code, Compared, ContentMarker, Digest, Fingerprint, NotModelled, Problem, Seen,
    Stage, Stats, Unmodelled, fingerprint,
};
use crate::plan::{Compat, Role};
use crate::sys;
use crate::walk;

/// A file surveyed: its marker, layout and compatibility.
pub(super) struct Surveyed {
    pub id: walk::FileId,
    pub role: Role,
    pub compat: Compat,
    pub marker: ContentMarker,
    pub layout: Layout,
    /// The planner could retire this file's data: it may be a destination,
    /// and (unprivileged) FIEMAP showed nothing shared and no prealloc, so
    /// its census is asserted complete.
    pub destination: bool,
}

/// A fingerprinted file.
pub(super) struct Scanned {
    pub id: walk::FileId,
    pub role: Role,
    pub compat: Compat,
    pub destination: bool,
    pub fingerprint: Fingerprint,
    pub layout: Layout,
}

/// Digests by layout ([`Layout::reuse_key`]), for files laid out the same
/// way, and whether each came from a cached hint.
type ByLayout = HashMap<Vec<layout::Extent>, (Digest, bool)>;

/// Where a file's fingerprint came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// Its cached fingerprint, for its marker.
    Cache,
    /// A file laid out the same way, fingerprinted before it this run.
    Layout,
    /// Its block hashes, read this run.
    Read,
}

/// What [`SetScan::keep`] looks at in a member of a group or class.
struct Member<'a> {
    id: walk::FileId,
    role: Role,
    destination: bool,
    layout: &'a Layout,
}

impl Surveyed {
    fn member(&self) -> Member<'_> {
        Member {
            id: self.id,
            role: self.role,
            destination: self.destination,
            layout: &self.layout,
        }
    }
}

impl Scanned {
    fn member(&self) -> Member<'_> {
        Member {
            id: self.id,
            role: self.role,
            destination: self.destination,
            layout: &self.layout,
        }
    }
}

/// What a group or class of one size and compatibility can lead to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// A retirement may come of it: two members, one a possible
    /// destination, and not all of them referencing the same bytes.
    Worth,
    /// Fewer than two members: nothing to share.
    Single,
    /// Every member references the same bytes already
    /// ([`Layout::sharing_key`]; unprivileged, only shared files qualify,
    /// and none of them is a destination).
    AlreadyShared,
    /// No member may be a destination.
    NoDestination,
}

fn verdict<'a>(members: impl IntoIterator<Item = Member<'a>>, nodatasum: bool) -> Verdict {
    let mut count = 0;
    let mut destination = false;
    let mut keys = Vec::new();
    for m in members {
        count += 1;
        destination |= m.destination;
        keys.push(m.layout.sharing_key(nodatasum));
    }
    if count < 2 {
        Verdict::Single
    } else if keys[0].is_some() && keys.windows(2).all(|w| w[0] == w[1]) {
        Verdict::AlreadyShared
    } else if !destination {
        Verdict::NoDestination
    } else {
        Verdict::Worth
    }
}

/// What came of a candidate set, for the thread that runs the scan.
#[derive(Default)]
pub(super) struct Found {
    /// Classes of equal files.
    pub nominated: Vec<Vec<Scanned>>,
    pub unmodelled: Vec<Unmodelled>,
    pub fingerprints: Vec<(walk::FileId, Fingerprint)>,
    /// The files of `fingerprints` whose fingerprint was cached.
    pub hinted: Vec<walk::FileId>,
    pub long_surveys: Vec<(walk::FileId, LongSurvey)>,
    /// Hashes of blocks that had to be read, for partial matching.
    pub read_hashes: Vec<(walk::FileId, BlockHashes)>,
    pub left_out: Vec<(walk::FileId, Problem)>,
}

/// One candidate set on its way through the passes.
struct SetScan<'a> {
    files: &'a Files<'a>,
    stats: &'a Mutex<Stats>,
    cancelled: &'a AtomicBool,
    found: Found,
}

/// Whether a set of same-size files is worth surveying: two files, one of
/// them a possible destination.
pub(super) fn compared(set: &[Seen]) -> bool {
    set.len() >= 2 && set.iter().any(|s| s.role == Role::Both)
}

/// Surveys, fingerprints and nominates `set`, counting in `stats` as it goes.
/// Once `cancelled`, stops before the next file.
pub(super) fn scan_set(
    set: Vec<Seen>,
    files: &Files<'_>,
    stats: &Mutex<Stats>,
    cancelled: &AtomicBool,
) -> Found {
    let mut scan = SetScan {
        files,
        stats,
        cancelled,
        found: Found::default(),
    };
    if !compared(&set) {
        let (size, ids) = (set[0].marker.size, set.iter().map(|s| s.id).collect());
        scan.leave_set(ids, size, NotModelled::NoDestination, Compared::Size);
        return scan.found;
    }
    for group in scan.survey(set) {
        let scanned = scan.fingerprint(group);
        let classes = scan.nominate(scanned);
        scan.found.nominated.extend(classes);
    }
    scan.found
}

impl SetScan<'_> {
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    fn count(&self, add: impl FnOnce(&mut Stats)) {
        add(&mut self.stats.lock().unwrap());
    }

    fn leave_out(&mut self, file: walk::FileId, problem: Problem) {
        self.found.left_out.push((file, problem));
    }

    fn leave_set(
        &mut self,
        files: Vec<walk::FileId>,
        size: u64,
        why: NotModelled,
        compared: Compared,
    ) {
        self.found.unmodelled.push(Unmodelled {
            files,
            size,
            why,
            compared,
        });
    }

    /// Keeps the members of `group` worth going on with, recording the
    /// others with what they are known to have in common: `compared`, or
    /// [`Compared::Extents`] if they all reference the same extents.
    fn keep<T>(
        &mut self,
        group: Vec<T>,
        compared: Compared,
        member: impl Fn(&T) -> Member<'_>,
        size: u64,
        nodatasum: bool,
    ) -> Option<Vec<T>> {
        let (why, compared) = match verdict(group.iter().map(&member), nodatasum) {
            Verdict::Worth => return Some(group),
            Verdict::Single => return None,
            Verdict::AlreadyShared => (NotModelled::AlreadyShared, Compared::Extents),
            Verdict::NoDestination => {
                // Unprivileged, a file that may be a destination by its role
                // may still not be one: its data shows as shared (or
                // preallocated). Shared is the cause only if it is every
                // such file's.
                let mut eligible = (group.iter().map(&member)).filter(|m| m.role == Role::Both);
                let shared = eligible.next().is_some_and(|first| first.layout.shared)
                    && eligible.all(|m| m.layout.shared);
                let why = if shared {
                    NotModelled::Shared
                } else {
                    NotModelled::NoDestination
                };
                (why, compared)
            }
        };
        let files = group.iter().map(|m| member(m).id).collect();
        self.leave_set(files, size, why, compared);
        None
    }

    /// Whole-file classes of a fingerprinted group: equal block hash digest.
    fn nominate(&mut self, scanned: Vec<Scanned>) -> Vec<Vec<Scanned>> {
        let mut classes: BTreeMap<(Compat, Digest), Vec<Scanned>> = BTreeMap::new();
        for s in scanned {
            let key = (s.compat, s.fingerprint.digest);
            classes.entry(key).or_default().push(s);
        }
        (classes.into_values())
            .filter_map(|c| {
                let (size, nodatasum) = (c[0].fingerprint.marker.size, c[0].compat.nodatasum);
                self.keep(c, Compared::Csum, Scanned::member, size, nodatasum)
            })
            .collect()
    }

    /// Surveys a candidate set and groups it by compatibility, keeping the
    /// groups worth fingerprinting.
    fn survey(&mut self, set: Vec<Seen>) -> Vec<Vec<Surveyed>> {
        let mut groups: BTreeMap<Compat, Vec<Surveyed>> = BTreeMap::new();
        for seen in set {
            if self.cancelled() {
                return Vec::new();
            }
            match self.survey_one(&seen) {
                Ok(s) => {
                    if self.files.matches_partially(s.marker.size) {
                        (self.found.long_surveys)
                            .push((s.id, LongSurvey::of(&s, self.files.block())));
                    }
                    groups.entry(s.compat).or_default().push(s)
                }
                Err(problem) => {
                    self.leave_out(seen.id, problem);
                    self.count(|stats| stats.done(seen.marker.size));
                }
            }
        }
        (groups.into_values())
            .filter_map(|g| {
                let (size, nodatasum) = (g[0].marker.size, g[0].compat.nodatasum);
                let files = g.len();
                let kept = self.keep(g, Compared::Size, Surveyed::member, size, nodatasum);
                if kept.is_none() {
                    self.count(|stats| (0..files).for_each(|_| stats.done(size)));
                }
                kept
            })
            .collect()
    }

    fn survey_one(&self, seen: &Seen) -> Result<Surveyed, Problem> {
        self.files.hook(Stage::Survey, seen.id);
        let (fd, stat) = self.files.reopen(seen.id)?;
        let fd = fd.as_fd();
        let marker = ContentMarker::of(&stat);
        if (marker, stat.uid) != (seen.marker, seen.uid) {
            return Err(Code::Changed.into());
        }
        let block = self.files.block();
        let layout = if self.files.root {
            let identity = self.files.inventory.file(seen.id).identity;
            let wait = self.files.waits_for_writes(seen.id);
            Layout::from_items(fd, identity.subvol, identity.ino, block, wait)?
        } else {
            Layout::from_fiemap(fd, 0..u64::MAX, block)?
        };
        if amplified(&layout, stat.size, block) {
            return Err(Code::Amplified.into());
        }
        let nodatasum = fingerprint::is_nodatasum(fd, &self.files.fs)?;
        // Unchanged after, too: the layout and flag are the file's as of
        // this marker (a fingerprint that needs no reading rests on that).
        if ContentMarker::of(&sys::statx(fd)?) != marker {
            return Err(Code::Changed.into());
        }
        let unshared = self.files.root || !(layout.shared || layout.has_prealloc());
        Ok(Surveyed {
            id: seen.id,
            role: seen.role,
            compat: Compat {
                owner: (!self.files.options.cross_owner).then_some(stat.uid),
                nodatasum,
            },
            marker,
            destination: seen.role == Role::Both && unshared,
            layout,
        })
    }

    /// Fingerprints a surveyed group.
    fn fingerprint(&mut self, group: Vec<Surveyed>) -> Vec<Scanned> {
        let mut by_layout = ByLayout::new();
        let mut scanned = Vec::with_capacity(group.len());
        for s in group {
            if self.cancelled() {
                return Vec::new();
            }
            let fingerprinted = self.fingerprint_one(&s, &mut by_layout);
            self.count(|stats| {
                stats.done(s.marker.size);
                stats.fingerprinted += u64::from(fingerprinted.is_ok());
            });
            match fingerprinted {
                Ok((fingerprint, from)) => {
                    // A copy laid out like another derives its fingerprint
                    // from that one's every run: not worth a cache record
                    // (snapshots make most files such copies).
                    if from != Source::Layout {
                        self.found.fingerprints.push((s.id, fingerprint));
                    }
                    if from == Source::Cache {
                        self.found.hinted.push(s.id);
                    }
                    scanned.push(Scanned {
                        id: s.id,
                        role: s.role,
                        compat: s.compat,
                        destination: s.destination,
                        fingerprint,
                        layout: s.layout,
                    });
                }
                Err(Stop::File(problem)) => self.leave_out(s.id, problem),
                Err(Stop::Cancelled) => return Vec::new(),
            }
        }
        scanned
    }

    /// The fingerprint of `s` and where it came from. The survey read its
    /// layout and `NODATASUM` flag with its marker unchanged before and
    /// after, so a cached fingerprint for this marker, or the digest of a
    /// file laid out the same way, is its fingerprint as of the same content
    /// without opening it again. Otherwise its hashes are read, with its
    /// marker still the survey's until after.
    fn fingerprint_one(
        &mut self,
        s: &Surveyed,
        by_layout: &mut ByLayout,
    ) -> Result<(Fingerprint, Source), Stop> {
        let reuse_key = s.layout.reuse_key(s.compat.nodatasum);
        let hit = (self.files.cached(s.id).map(|c| c.fingerprint))
            .filter(|hit| (hit.marker, hit.nodatasum) == (s.marker, s.compat.nodatasum));
        let (digest, hinted, from) = if let Some(hit) = hit {
            self.count(|stats| stats.fingerprint_cache_hits += 1);
            (hit.digest, true, Source::Cache)
        } else if let Some(&(digest, hinted)) = reuse_key.and_then(|key| by_layout.get(key)) {
            self.count(|stats| stats.layout_shortcuts += 1);
            (digest, hinted, Source::Layout)
        } else {
            let files = self.files;
            let fd = files.reopen_unchanged(s.id, s.marker)?;
            let fd = fd.as_fd();
            // Discovery reads shouldn't push useful pages out of the cache.
            rustix::fs::fadvise(fd, 0, None, Advice::NoReuse)?;
            let mut sequence = fingerprint::SequenceHasher::new();
            let (size, nodatasum) = (s.marker.size, s.compat.nodatasum);
            let mut blocks = Blocks::new(fd, size, nodatasum, &files.fs)
                .knowing(files.cached_hashes(s.id, s.marker, nodatasum));
            if files.matches_partially(size) {
                // The other threads may be learning too.
                blocks = blocks.learning(files.hash_room.left() / super::pool::THREADS);
            }
            let hashed =
                blocks.sequence(&s.layout, || self.cancelled(), |hash| sequence.push(&hash));
            self.count(|stats| {
                stats.fingerprint_bytes_read += blocks.bytes_read();
                stats.fingerprint_cache_hits += u64::from(blocks.used_known);
            });
            hashed?;
            self.files.hook(Stage::Fingerprint, s.id);
            if ContentMarker::of(&sys::statx(fd)?) != s.marker {
                return Err(Code::Changed.into());
            }
            if let Some(read) = blocks.learned().and_then(|h| files.hash_room.keep(h)) {
                self.found.read_hashes.push((s.id, read));
            }
            (sequence.finish(), false, Source::Read)
        };
        if let Some(key) = reuse_key {
            by_layout.entry(key.to_vec()).or_insert((digest, hinted));
        }
        let fingerprint = Fingerprint {
            marker: s.marker,
            nodatasum: s.compat.nodatasum,
            digest,
        };
        Ok((fingerprint, from))
    }
}

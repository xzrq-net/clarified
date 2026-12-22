//! Extent-level (partial-file) nomination, root mode (docs/design.md
//! "Nominate": extent-level). Every file that could take part is
//! streamed once through the sampled matcher of [`crate::extent`]; its
//! classes of equal ranges are modelled together
//! with the whole-file classes.
//!
//! 1. **Survey** each file at least `--min-size` long: reopened, its marker
//!    checked against the walk's, its extent items read (without allocation
//!    generations), its `NODATASUM` flag. Files laid out the same way are
//!    then told apart by their identified layouts ([`Layout::reuse_key`]):
//!    a file whose extents are exactly another's (a snapshot's unchanged
//!    copy, a reflink) is a *mirror*. Only the first of each such set is
//!    matched; the others join its classes at the same offsets. Files of a compatibility that has no possible
//!    destination are not matched at all.
//! 2. **Match.** The matcher streams each file's block hashes and looks up
//!    neighbouring blocks on demand ([`Source`]). Hashes come from
//!    `GET_CSUMS` where the kernel has stored csums, else from reading
//!    (compressed, `NODATASUM`, zero csums). Those
//!    read hashes are kept per file ([`BlockHashes`]): lookups use them
//!    instead of reading again, and so does a later run, through the
//!    cache, while the file's marker holds. Every
//!    stream and every lookup window is bracketed by the file's content
//!    marker; a file that changes or can't be read is invalidated, which
//!    only drops its own matches.
//! 3. **Classes.** Each class keeps the members whose layouts could be read
//!    again (with generations, for the model). It is dropped if no member
//!    (or mirror) may be a destination, or if it only restates a whole-file
//!    class (same files, same offsets). Sub-ranges where every member
//!    already references the same bytes are cut out: nothing can be
//!    retired there, so they are not modelled.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::os::fd::AsFd;

use rustix::fs::Advice;

use super::fingerprint::{self, Blocks, Stop};
use super::layout::{Layout, Place, Span};
use super::model::Run;
use super::{
    BlockHashes, Code, ContentMarker, ExtentOptions, FileHashes, Pass, Phase, Problem,
    SamplingReport, Scanner, Seen, Stage, Stats,
};
use crate::csum::{self, Checksum};
use crate::extent::{
    self, BlockHash, BlockSource, Candidate, FileInfo, FileIssue, HashSpan, ReadError,
    SamplingPolicy,
};
use crate::plan::{self, Compat, FilePos, Role};
use crate::sys;
use crate::walk;

/// Blocks per lookup window: their hashes are fetched together (one
/// `GET_CSUMS` call, or one read) and kept together.
const WINDOW: u64 = 256;
/// Lookup windows kept (each at most `WINDOW` hashes of 34 bytes: about
/// 35 MiB in all).
const WINDOWS: usize = 4096;
/// Bytes accounted per extent of a member's layout: the layout's own entry,
/// the model builder's index of it, the planner's model extent and segment.
const LAYOUT_EXTENT_BYTES: usize = 256;
/// Member lookups the already-shared cut of one class may take ([`unshared`]).
const CUT_WORK: u128 = 1 << 24;

/// A file the matcher may see, as surveyed.
#[derive(Clone, Copy)]
struct Entry {
    id: walk::FileId,
    role: Role,
    compat: Compat,
    marker: ContentMarker,
    /// Bytes stored, not counting holes and preallocated space.
    data: u64,
}

/// What a whole-file survey of a file at least `--min-size` long already
/// tells extent-level matching, besides what the walk saw: its
/// `NODATASUM` flag and its identified layout's key, if it has one
/// ([`Scanner::identified_key`]), and how much data it has. Its marker was
/// the walk's.
pub(super) struct LongSurvey {
    nodatasum: bool,
    data: u64,
    identified: Option<[u8; 32]>,
}

impl LongSurvey {
    /// From a survey, which reads identified layouts.
    pub(super) fn of(s: &super::sets::Surveyed, block: u64) -> LongSurvey {
        let nodatasum = s.compat.nodatasum;
        let identified = s.layout.reuse_key(nodatasum);
        LongSurvey {
            nodatasum,
            data: s.layout.data_bytes(s.marker.size.next_multiple_of(block)),
            identified: identified.map(|e| layout_key(s.marker.size, e)),
        }
    }
}

/// A member of a class, with what the model needs: its layout read after
/// matching, with allocation generations.
pub(super) struct PartialFile {
    pub role: Role,
    pub compat: Compat,
    pub marker: ContentMarker,
    pub layout: Layout,
}

/// What extent-level matching found.
pub(super) struct Partial {
    /// Matcher file `i` is inventory file `ids[i]`.
    ids: Vec<walk::FileId>,
    /// Every member of a class, and every mirror of one.
    pub files: BTreeMap<walk::FileId, PartialFile>,
    /// A matched file's mirrors: files with exactly its extents, matched
    /// through it.
    mirrors: HashMap<walk::FileId, Vec<walk::FileId>>,
    /// Classes in matcher ids.
    pub classes: Vec<Candidate>,
}

impl Partial {
    fn empty() -> Partial {
        Partial {
            ids: Vec::new(),
            files: BTreeMap::new(),
            mirrors: HashMap::new(),
            classes: Vec::new(),
        }
    }

    fn walk_id(&self, member: FilePos) -> walk::FileId {
        self.ids[member.file.0]
    }

    /// The member's file and its mirrors, all at the member's offset.
    fn expanded(&self, member: FilePos) -> impl Iterator<Item = (walk::FileId, u64)> + '_ {
        let id = self.walk_id(member);
        let mirrors = self.mirrors.get(&id).map_or(&[][..], Vec::as_slice);
        std::iter::once(id)
            .chain(mirrors.iter().copied())
            .map(move |f| (f, member.offset))
    }

    /// The classes as the model takes them, mirrors included, without the
    /// files in `left`.
    pub fn runs(&self, left: &HashSet<walk::FileId>) -> Vec<Run> {
        (self.classes.iter())
            .map(|class| Run {
                members: (class.members())
                    .flat_map(|m| self.expanded(m))
                    .filter(|(file, _)| !left.contains(file))
                    .collect(),
                len: class.len_bytes(),
            })
            .filter(|run| run.members.len() >= 2)
            .collect()
    }
}

/// The matcher's lookups were stopped by [`super::Observer::cancelled`].
#[derive(Debug)]
struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled")
    }
}

impl Scanner<'_> {
    /// Steps 1 to 3 of the module docs, for the files of `seen` (the walk's
    /// files at least `--min-size` long). `covered` maps the files of each
    /// whole-file class (or set left out) to an index of it, to recognize
    /// classes that restate one.
    pub(super) fn partial(
        &mut self,
        seen: &[Seen],
        options: ExtentOptions,
        covered: &HashMap<walk::FileId, usize>,
    ) -> (Partial, SamplingReport) {
        let (entries, mirror_entries) = self.survey_partial(seen);
        let data: u64 = entries.iter().map(|e| e.data).sum();
        let mut report = SamplingReport {
            options,
            policy: SamplingPolicy::fitting(data / self.files.block(), options.max_entries),
            files: 0,
            mirrors: 0,
            coverage: None,
            failed: None,
            classes: 0,
            layouts_over_budget: 0,
            classes_over_budget: 0,
            mirrors_dropped: 0,
        };
        if self.cancelled {
            return (Partial::empty(), report);
        }
        report.files = entries.len() as u64;
        report.mirrors = mirror_entries.values().map(|m| m.len() as u64).sum();
        let mirrors = (mirror_entries.iter())
            .map(|(&id, m)| (id, m.iter().map(|e| e.id).collect()))
            .collect();

        let infos: Vec<FileInfo> = (entries.iter().enumerate())
            .map(|(i, e)| FileInfo {
                id: plan::FileId(i),
                size: e.marker.size,
                compat: e.compat,
            })
            .collect();
        let matcher = extent::Options {
            block_size: self.files.block(),
            min_size: options.min_size,
            policy: report.policy,
            max_entries: options.max_entries,
        };
        self.stats.pass = Some(Pass::over(entries.iter().map(|e| e.marker.size)));
        let mut found = Vec::new();
        let memos = (entries.iter())
            .map(|e| match self.read_hashes.remove(&e.id) {
                Some(hashes) => Some(Memo::Read(hashes)),
                None => {
                    (self.files.cached_hashes(e.id, e.marker, e.compat.nodatasum)).map(Memo::Cached)
                }
            })
            .collect();
        let mut source = Source {
            zero: self.zero_csum(),
            scanner: self,
            entries: &entries,
            windows: Windows::default(),
            failed: HashMap::new(),
            memos,
        };
        let coverage = extent::find(&infos, matcher, &mut source, |c| found.push(c));
        // What was read is kept for the cache, whatever came after.
        let read = source.into_read();
        self.block_hashes.extend(read);
        let coverage = match coverage {
            Ok(coverage) => coverage,
            Err(extent::Error::Source(Cancelled)) => {
                self.cancelled = true;
                return (Partial::empty(), report);
            }
            Err(extent::Error::Input(problem)) => {
                // The stream contradicted what was declared: a bug here,
                // never a property of the files. Whole-file results stand.
                report.failed = Some(problem.to_string());
                return (Partial::empty(), report);
            }
        };
        report.classes = found.len() as u64;
        report.coverage = Some(coverage);

        let mut partial = Partial {
            ids: entries.iter().map(|e| e.id).collect(),
            files: BTreeMap::new(),
            mirrors,
            classes: Vec::new(),
        };
        // A class can only retire something with a possible destination.
        let roles: HashMap<walk::FileId, Role> = (entries.iter())
            .chain(mirror_entries.values().flatten())
            .map(|e| (e.id, e.role))
            .collect();
        found.retain(|c| {
            (c.members()).any(|m| partial.expanded(m).any(|(f, _)| roles[&f] == Role::Both))
        });
        let budget = options.max_entries.saturating_mul(extent::BYTES_PER_ENTRY);
        self.read_layouts(
            &mut partial,
            &entries,
            &mirror_entries,
            &found,
            budget,
            &mut report,
        );
        // The matcher bounds its classes' members; mirrors multiply them.
        let mut room = options.max_entries;
        for class in found {
            if self.cancel_now() {
                return (Partial::empty(), report);
            }
            let Some(class) = class.retain(|m| partial.files.contains_key(&partial.walk_id(m)))
            else {
                continue;
            };
            if restates_whole_file(&partial, &class, covered) {
                continue;
            }
            for class in unshared(&partial, class, self.files.block()) {
                let members: usize = class.members().map(|m| partial.expanded(m).count()).sum();
                match room.checked_sub(members) {
                    Some(left) => {
                        room = left;
                        partial.classes.push(class);
                    }
                    None => report.classes_over_budget += 1,
                }
            }
        }
        (partial, report)
    }

    /// Step 1: the files to match, in walk order, and the mirrors of each.
    fn survey_partial(&mut self, seen: &[Seen]) -> (Vec<Entry>, HashMap<walk::FileId, Vec<Entry>>) {
        let mut surveyed: Vec<(Entry, Option<[u8; 32]>)> = Vec::new();
        // Files a whole-file survey looked at, as (index into `surveyed`,
        // identified key): their mirrors are among them, if anywhere. A
        // mirror has the same size and compatibility, so it was in the same
        // candidate set, which was surveyed whole or not at all.
        let mut known: Vec<(usize, [u8; 32])> = Vec::new();
        let long_surveys = std::mem::take(&mut self.long_surveys);
        for s in seen {
            if self.cancel_now() {
                return (Vec::new(), HashMap::new());
            }
            if self.left.contains(&s.id) {
                continue;
            }
            // Surveyed already (with its marker the walk's): any change
            // since shows when it is read again.
            if let Some(l) = long_surveys.get(&s.id) {
                let entry = Entry {
                    id: s.id,
                    role: s.role,
                    compat: Compat {
                        owner: (!self.files.options.cross_owner).then_some(s.uid),
                        nodatasum: l.nodatasum,
                    },
                    marker: s.marker,
                    data: l.data,
                };
                if let Some(key) = l.identified {
                    known.push((surveyed.len(), key));
                }
                surveyed.push((entry, None));
                continue;
            }
            match self.survey_extent(s) {
                Ok(entry) => surveyed.push(entry),
                Err(problem) => self.leave_out(s.id, problem),
            }
            self.stats.done(s.marker.size);
            self.observer.progress(Phase::Fingerprint, &self.stats);
        }
        drop(long_surveys);
        // Only compatibilities with a possible destination take part.
        let useful: HashSet<Compat> = (surveyed.iter())
            .filter(|(e, _)| e.role == Role::Both)
            .map(|(e, _)| e.compat)
            .collect();
        let kept: Vec<bool> = surveyed
            .iter()
            .map(|(e, _)| useful.contains(&e.compat))
            .collect();

        // Same extent items (unidentified): perhaps mirrors. Telling needs
        // the allocations' generations, read only for these (unless a
        // whole-file survey read them).
        let mut alike: HashMap<(Compat, [u8; 32]), Vec<usize>> = HashMap::new();
        for (i, (e, key)) in surveyed.iter().enumerate() {
            if let Some(key) = key.filter(|_| kept[i]) {
                alike.entry((e.compat, key)).or_default().push(i);
            }
        }
        let mut mirror_of: HashMap<usize, usize> = HashMap::new();
        let mut first_of: HashMap<(Compat, [u8; 32]), usize> = HashMap::new();
        for (i, key) in known.into_iter().filter(|&(i, _)| kept[i]) {
            let first = *first_of.entry((surveyed[i].0.compat, key)).or_insert(i);
            if first != i {
                mirror_of.insert(i, first);
            }
        }
        let mut sets: Vec<Vec<usize>> = alike.into_values().filter(|s| s.len() > 1).collect();
        sets.sort();
        for set in sets {
            let mut by_layout: HashMap<[u8; 32], usize> = HashMap::new();
            for i in set {
                if self.cancel_now() {
                    return (Vec::new(), HashMap::new());
                }
                let entry = surveyed[i].0;
                match self.identified_key(entry) {
                    Ok(Some(key)) => {
                        let first = *by_layout.entry(key).or_insert(i);
                        if first != i {
                            mirror_of.insert(i, first);
                        }
                    }
                    Ok(None) => {}
                    Err(problem) => {
                        self.leave_out(entry.id, problem);
                        mirror_of.insert(i, usize::MAX);
                    }
                }
            }
        }
        let mut entries = Vec::new();
        let mut mirrors: HashMap<walk::FileId, Vec<Entry>> = HashMap::new();
        for (i, (entry, _)) in surveyed.iter().enumerate().filter(|&(i, _)| kept[i]) {
            match mirror_of.get(&i) {
                None => entries.push(*entry),
                Some(&usize::MAX) => {}
                Some(&first) => mirrors
                    .entry(surveyed[first].0.id)
                    .or_default()
                    .push(*entry),
            }
        }
        (entries, mirrors)
    }

    /// A file at least `--min-size` long, as step 1 sees it, with a key
    /// equal for files with the same unidentified extent items (none for
    /// `NODATASUM` files, whose data may change in place).
    fn survey_extent(&mut self, seen: &Seen) -> Result<(Entry, Option<[u8; 32]>), Problem> {
        self.files.hook(Stage::Survey, seen.id);
        let (fd, stat) = self.files.reopen(seen.id)?;
        let fd = fd.as_fd();
        let marker = ContentMarker::of(&stat);
        if (marker, stat.uid) != (seen.marker, seen.uid) {
            return Err(Code::Changed.into());
        }
        let identity = self.files.inventory.file(seen.id).identity;
        let block = self.files.block();
        let wait = self.files.waits_for_writes(seen.id);
        let layout =
            Layout::from_items_unidentified(fd, identity.subvol, identity.ino, block, wait)?;
        if super::files::amplified(&layout, marker.size, block) {
            return Err(Code::Amplified.into());
        }
        let nodatasum = fingerprint::is_nodatasum(fd, &self.files.fs)?;
        let entry = Entry {
            id: seen.id,
            role: seen.role,
            compat: Compat {
                owner: (!self.files.options.cross_owner).then_some(stat.uid),
                nodatasum,
            },
            marker,
            data: layout.data_bytes(marker.size.next_multiple_of(block)),
        };
        let key = (!nodatasum).then(|| layout_key(marker.size, &layout.extents));
        Ok((entry, key))
    }

    /// The key of the file's identified layout, if it has one
    /// ([`Layout::reuse_key`]): equal keys, equal content.
    fn identified_key(&mut self, entry: Entry) -> Result<Option<[u8; 32]>, Problem> {
        let layout = self.layout_unchanged(entry.id, entry.marker)?;
        Ok(layout
            .reuse_key(entry.compat.nodatasum)
            .map(|extents| layout_key(entry.marker.size, extents)))
    }

    /// The file's identified layout, read with its marker unchanged before
    /// and after.
    fn layout_unchanged(
        &mut self,
        id: walk::FileId,
        marker: ContentMarker,
    ) -> Result<Layout, Problem> {
        let fd = self.files.reopen_unchanged(id, marker)?;
        let identity = self.files.inventory.file(id).identity;
        let wait = self.files.waits_for_writes(id);
        let layout = Layout::from_items(
            fd.as_fd(),
            identity.subvol,
            identity.ino,
            self.files.block(),
            wait,
        )?;
        if ContentMarker::of(&sys::statx(fd.as_fd())?) != marker {
            return Err(Code::Changed.into());
        }
        Ok(layout)
    }

    /// Reads the layouts of the classes' members and their mirrors, in
    /// matcher order, while their extents fit `budget` bytes (the index's,
    /// free again by now: layouts are what the model and planner hold per
    /// extent). Files past it take no part (`layouts_over_budget`). A mirror
    /// whose extents are no longer exactly its file's is dropped
    /// (`mirrors_dropped`): it was matched as that file, so it can't stand on
    /// its own.
    fn read_layouts(
        &mut self,
        partial: &mut Partial,
        entries: &[Entry],
        mirror_entries: &HashMap<walk::FileId, Vec<Entry>>,
        classes: &[Candidate],
        budget: usize,
        report: &mut SamplingReport,
    ) {
        let members: BTreeSet<usize> = (classes.iter())
            .flat_map(|c| c.members().map(|m| m.file.0))
            .collect();
        let mut extents: usize = 0;
        let mut fits = |layout: &Layout| {
            let with = extents.saturating_add(layout.extents.len());
            let fits = with.saturating_mul(LAYOUT_EXTENT_BYTES) <= budget;
            if fits {
                extents = with;
            }
            fits
        };
        for i in members {
            if self.cancel_now() {
                return;
            }
            let entry = entries[i];
            let layout = match self.layout_unchanged(entry.id, entry.marker) {
                Ok(layout) => layout,
                Err(problem) => {
                    self.leave_out(entry.id, problem);
                    continue;
                }
            };
            if !fits(&layout) {
                report.layouts_over_budget += 1;
                continue;
            }
            let mut kept = Vec::new();
            for mirror in mirror_entries.get(&entry.id).map_or(&[][..], Vec::as_slice) {
                match self.layout_unchanged(mirror.id, mirror.marker) {
                    Ok(theirs)
                        if theirs.reuse_key(false).is_some()
                            && theirs.reuse_key(false) == layout.reuse_key(false) =>
                    {
                        if !fits(&theirs) {
                            report.layouts_over_budget += 1;
                            continue;
                        }
                        kept.push(mirror.id);
                        partial.files.insert(
                            mirror.id,
                            PartialFile {
                                role: mirror.role,
                                compat: mirror.compat,
                                marker: mirror.marker,
                                layout: theirs,
                            },
                        );
                    }
                    Ok(_) => {
                        // Its extents moved (relocation, say): it was
                        // matched as its file, so it can't stand alone.
                        report.mirrors_dropped += 1;
                        self.leave_out(mirror.id, Code::Changed.into());
                    }
                    Err(problem) => self.leave_out(mirror.id, problem),
                }
            }
            if kept.is_empty() {
                partial.mirrors.remove(&entry.id);
            } else {
                partial.mirrors.insert(entry.id, kept);
            }
            partial.files.insert(
                entry.id,
                PartialFile {
                    role: entry.role,
                    compat: entry.compat,
                    marker: entry.marker,
                    layout,
                },
            );
        }
        self.stats.extent_mirrors = partial.mirrors.values().map(|m| m.len() as u64).sum();
    }

    /// The native csum of an all-zero block.
    fn zero_csum(&self) -> Checksum {
        let zeros = vec![0; self.files.block() as usize];
        csum::compute(self.files.fs.csum_type, &zeros).expect("scan checks the csum type first")
    }
}

/// A key of a file's size and extents, equal for files laid out the same.
fn layout_key(size: u64, extents: &[super::layout::Extent]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("clarified 2026-10-01 layout key v1");
    hasher.update(&size.to_le_bytes());
    for e in extents {
        hasher.update(&e.offset.to_le_bytes());
        hasher.update(&e.len.to_le_bytes());
        hasher.update(&[u8::from(e.prealloc)]);
        if let Place::Item { alloc, offset } = e.place {
            hasher.update(&alloc.disk_bytenr.to_le_bytes());
            hasher.update(&alloc.disk_num_bytes.to_le_bytes());
            hasher.update(&alloc.generation.map_or([0xff; 9], |g| {
                let mut b = [0; 9];
                b[1..].copy_from_slice(&g.to_le_bytes());
                b
            }));
            hasher.update(&offset.to_le_bytes());
        }
    }
    *hasher.finalize().as_bytes()
}

/// Whether every member of `class` sits at the same offset in files of
/// one whole-file class (or one set of whole files left out): its
/// equality is that class's, already modelled or explained.
fn restates_whole_file(
    partial: &Partial,
    class: &Candidate,
    covered: &HashMap<walk::FileId, usize>,
) -> bool {
    let mut members = class.members();
    let Some(first) = members.next() else {
        return false;
    };
    let Some(&set) = covered.get(&partial.walk_id(first)) else {
        return false;
    };
    members.all(|m| m.offset == first.offset && covered.get(&partial.walk_id(m)) == Some(&set))
}

/// Part of a member's range in [`unshared`]: `[start, end)` relative to the
/// member's offset, and where its first block lives, if identified written
/// data: (disk_bytenr, generation, offset into the allocation).
#[derive(Clone, Copy)]
struct Piece {
    start: u64,
    end: u64,
    physical: Option<(u64, u64, u64)>,
}

/// `class` without its sub-ranges where every member references the same
/// bytes already: the slices left, or the class itself.
fn unshared(partial: &Partial, class: Candidate, block: u64) -> Vec<Candidate> {
    let len = class.len_bytes();
    // Per member, its pieces over the range: relative start and end, and
    // the physical block at the start if identified written data.
    let mut pieces: Vec<Vec<Piece>> = Vec::new();
    let mut bounds = vec![0, len];
    for member in class.members() {
        let layout = &partial.files[&partial.walk_id(member)].layout;
        let (start, end) = (member.offset, member.offset + len);
        let first = layout.extents.partition_point(|e| e.end() <= start);
        let mut mine = Vec::new();
        for e in layout.extents[first..]
            .iter()
            .take_while(|e| e.offset < end)
        {
            let (s, t) = (e.offset.max(start), e.end().min(end));
            let physical = match e.place {
                Place::Item { alloc, offset } if !e.prealloc => alloc
                    .generation
                    .map(|g| (alloc.disk_bytenr, g, offset + (s - e.offset))),
                _ => None,
            };
            mine.push(Piece {
                start: s - start,
                end: t - start,
                physical,
            });
            bounds.extend([s - start, t - start]);
        }
        pieces.push(mine);
    }
    bounds.sort_unstable();
    bounds.dedup();
    // Every member is looked up at every bound (each lookup a binary
    // search): too many, and the class stays whole. The planner finds
    // nothing to retire in what is shared.
    if (pieces.len() as u128) * (bounds.len() as u128) > CUT_WORK {
        return vec![class];
    }
    // The physical block at relative position `at` of a member.
    let at = |mine: &[Piece], at: u64| {
        let i = mine.partition_point(|p| p.end <= at);
        let piece = mine.get(i)?;
        (piece.start <= at && at < piece.end)
            .then_some(piece.physical)?
            .map(|(bytenr, generation, offset)| (bytenr, generation, offset + (at - piece.start)))
    };
    let mut keep: Vec<(u64, u64)> = Vec::new();
    for w in bounds.windows(2) {
        let (s, t) = (w[0], w[1]);
        let first = at(&pieces[0], s);
        let shared = first.is_some() && pieces[1..].iter().all(|mine| at(mine, s) == first);
        if shared {
            continue;
        }
        match keep.last_mut() {
            Some(last) if last.1 == s => last.1 = t,
            _ => keep.push((s, t)),
        }
    }
    if keep == [(0, len)] {
        return vec![class];
    }
    let mut slices = Vec::new();
    for (s, t) in keep {
        match class.slice(s, t - s, block) {
            Some(slice) => slices.push(slice),
            // Only an unaligned cut (never from block-aligned extents) ends
            // here: keep the class whole rather than guess.
            None => return vec![class],
        }
    }
    slices
}

/// A stream's spans, runs of one hash merged, handed on as they end.
struct Spans<'e> {
    each: &'e mut dyn FnMut(HashSpan),
    span: Option<HashSpan>,
}

impl Spans<'_> {
    fn push(&mut self, HashSpan { hash, blocks }: HashSpan) {
        if blocks == 0 {
            return;
        }
        match &mut self.span {
            Some(s) if s.hash == hash => s.blocks += blocks,
            _ => {
                if let Some(s) = self.span.replace(HashSpan { hash, blocks }) {
                    (self.each)(s);
                }
            }
        }
    }

    fn finish(mut self) {
        if let Some(s) = self.span.take() {
            (self.each)(s);
        }
    }
}

/// Lookup windows, least recently used first out.
#[derive(Default)]
struct Windows {
    map: HashMap<(usize, u64), (u64, Vec<BlockHash>)>,
    order: BTreeMap<u64, (usize, u64)>,
    clock: u64,
}

impl Windows {
    fn get(&mut self, key: (usize, u64)) -> Option<&[BlockHash]> {
        let (stamp, hashes) = self.map.get_mut(&key)?;
        self.order.remove(stamp);
        self.clock += 1;
        *stamp = self.clock;
        self.order.insert(self.clock, key);
        Some(hashes)
    }

    fn insert(&mut self, key: (usize, u64), hashes: Vec<BlockHash>) {
        if self.map.len() >= WINDOWS
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.map.remove(&oldest);
        }
        self.clock += 1;
        self.order.insert(self.clock, key);
        self.map.insert(key, (self.clock, hashes));
    }
}

/// The matcher's [`BlockSource`]: files reopened by identity for each
/// stream and each lookup window, bracketed by their content markers.
struct Source<'s, 'a> {
    scanner: &'s mut Scanner<'a>,
    entries: &'s [Entry],
    zero: Checksum,
    windows: Windows,
    /// Files that failed, and how: they fail every later lookup the same way.
    failed: HashMap<usize, FileIssue>,
    /// Per file, the hashes of its blocks that need reading, if had: used
    /// instead of reading.
    memos: Vec<Option<Memo<'a>>>,
}

/// A file's hashes of blocks that need reading.
enum Memo<'c> {
    Cached(&'c BlockHashes),
    /// Read this run: for the cache too.
    Read(BlockHashes),
}

impl Memo<'_> {
    fn hashes(&self) -> &BlockHashes {
        match self {
            Memo::Cached(hashes) => hashes,
            Memo::Read(hashes) => hashes,
        }
    }
}

impl Source<'_, '_> {
    /// `hash` in the matcher's terms: written zeros apart from other data.
    fn matcher_hash(zero: Checksum, hash: fingerprint::BlockHash) -> HashSpan {
        let (hash, blocks) = match hash {
            fingerprint::BlockHash::Unwritten(blocks) => (BlockHash::Unwritten, blocks),
            fingerprint::BlockHash::Data(sum) if sum == zero => (BlockHash::Zero, 1),
            fingerprint::BlockHash::Data(sum) => (BlockHash::Data(sum), 1),
        };
        HashSpan { hash, blocks }
    }

    /// The block hashes read this run, of the files that stayed unchanged,
    /// for the cache.
    fn into_read(self) -> Vec<FileHashes> {
        let Source {
            scanner,
            entries,
            memos,
            failed,
            ..
        } = self;
        (memos.into_iter().enumerate())
            .filter(|(i, _)| !failed.contains_key(i))
            .filter_map(|(i, memo)| match memo? {
                Memo::Read(hashes) => {
                    let entry = entries[i];
                    Some(FileHashes {
                        identity: scanner.files.inventory.file(entry.id).identity,
                        marker: entry.marker,
                        nodatasum: entry.compat.nodatasum,
                        hashes,
                    })
                }
                Memo::Cached(_) => None,
            })
            .collect()
    }

    /// Records why file `i` can't supply its sequence; the matcher drops
    /// its matches.
    fn fail(&mut self, i: usize, problem: Problem) -> ReadError<Cancelled> {
        let issue = match problem.code {
            Code::Changed => FileIssue::Changed,
            _ => FileIssue::Unavailable,
        };
        self.scanner.leave_out(self.entries[i].id, problem);
        self.failed.insert(i, issue);
        ReadError::File(issue)
    }

    /// File `i`'s whole sequence.
    fn stream(&mut self, i: usize, each: &mut dyn FnMut(HashSpan)) -> Result<(), Stop> {
        let entry = self.entries[i];
        let files = self.scanner.files;
        let fd = files.reopen_unchanged(entry.id, entry.marker)?;
        let fd = fd.as_fd();
        // Discovery reads shouldn't push useful pages out of the cache.
        rustix::fs::fadvise(fd, 0, None, Advice::NoReuse)?;
        let identity = files.inventory.file(entry.id).identity;
        let wait = files.waits_for_writes(entry.id);
        let layout = Layout::from_items_unidentified(
            fd,
            identity.subvol,
            identity.ino,
            files.block(),
            wait,
        )?;
        let memo = self.memos[i].take();
        let nodatasum = entry.compat.nodatasum;
        let mut blocks = Blocks::new(fd, entry.marker.size, nodatasum, &files.fs)
            .knowing(memo.as_ref().map(Memo::hashes))
            .learning(files.hash_room.left());
        let mut spans = Spans { each, span: None };
        let streamed = blocks.sequence(
            &layout,
            || self.scanner.cancel_now(),
            |hash| spans.push(Self::matcher_hash(self.zero, hash)),
        );
        self.scanner.stats.extent_bytes_read += blocks.bytes_read();
        streamed?;
        spans.finish();
        files.hook(Stage::Fingerprint, entry.id);
        if ContentMarker::of(&sys::statx(fd)?) != entry.marker {
            return Err(Code::Changed.into());
        }
        if blocks.used_known && matches!(memo, Some(Memo::Cached(_))) {
            self.scanner.stats.extent_cache_hits += 1;
        }
        let read = blocks.learned().and_then(|h| files.hash_room.keep(h));
        self.memos[i] = read.map(Memo::Read).or(memo);
        Ok(())
    }

    /// The hashes of lookup window `window` of file `i`.
    fn fill(&mut self, i: usize, window: u64) -> Result<Vec<BlockHash>, Problem> {
        let entry = self.entries[i];
        let files = self.scanner.files;
        let fd = files.reopen_unchanged(entry.id, entry.marker)?;
        let fd = fd.as_fd();
        rustix::fs::fadvise(fd, 0, None, Advice::NoReuse)?;
        let block = files.block();
        let end = entry.marker.size.next_multiple_of(block);
        let start = window * WINDOW * block;
        let whole = Span {
            start,
            end: end.min(start + WINDOW * block),
            pieces: 1,
        };
        let nodatasum = entry.compat.nodatasum;
        let data = if nodatasum {
            let layout = Layout::from_fiemap(fd, whole.start..whole.end, block)?;
            layout.data_spans(whole.end)
        } else {
            vec![whole]
        };
        let mut blocks = Blocks::new(fd, entry.marker.size, nodatasum, &files.fs)
            .knowing(self.memos[i].as_ref().map(Memo::hashes));
        let count = ((whole.end - whole.start) / block) as usize;
        let mut out = vec![BlockHash::Unwritten; count];
        let hashed = data.into_iter().try_for_each(|mut span| {
            span.start = span.start.max(whole.start);
            let mut at = ((span.start - whole.start) / block) as usize;
            blocks.span(span, &mut |hash| {
                let run = Self::matcher_hash(self.zero, hash);
                let next = at + run.blocks as usize;
                out[at..next].fill(run.hash);
                at = next;
            })
        });
        self.scanner.stats.extent_bytes_read += blocks.bytes_read();
        hashed?;
        if ContentMarker::of(&sys::statx(fd)?) != entry.marker {
            return Err(Code::Changed.into());
        }
        Ok(out)
    }
}

impl BlockSource for Source<'_, '_> {
    type Error = Cancelled;

    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<Cancelled>> {
        let i = file.id.0;
        if self.scanner.cancel_now() {
            return Err(ReadError::Fatal(Cancelled));
        }
        let streamed = self.stream(i, each);
        self.scanner.stats.extent_files += 1;
        self.scanner.stats.done(self.entries[i].marker.size);
        self.scanner
            .observer
            .progress(Phase::Match, &self.scanner.stats);
        match streamed {
            Ok(()) => Ok(()),
            Err(Stop::Cancelled) => Err(ReadError::Fatal(Cancelled)),
            Err(Stop::File(problem)) => Err(self.fail(i, problem)),
        }
    }

    fn block(&mut self, file: plan::FileId, index: u64) -> Result<BlockHash, ReadError<Cancelled>> {
        let i = file.0;
        if let Some(&issue) = self.failed.get(&i) {
            return Err(ReadError::File(issue));
        }
        let key = (i, index / WINDOW);
        if let Some(window) = self.windows.get(key) {
            return Ok(window[(index % WINDOW) as usize]);
        }
        if self.scanner.cancel_now() {
            return Err(ReadError::Fatal(Cancelled));
        }
        let hashes = self
            .fill(i, key.1)
            .map_err(|problem| self.fail(i, problem))?;
        let hash = hashes[(index % WINDOW) as usize];
        self.windows.insert(key, hashes);
        self.scanner.stats.extent_windows += 1;
        if self.scanner.stats.extent_windows.is_multiple_of(256) {
            // How many lookups there will be isn't known.
            let stats = Stats {
                pass: None,
                ..self.scanner.stats
            };
            self.scanner.observer.progress(Phase::Match, &stats);
        }
        Ok(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extent::{ReadError, SamplingPolicy};

    /// A matcher source with [`Source`]'s window rules, over synthetic
    /// files: file pairs `2i`, `2i + 1` hold the same `blocks` blocks,
    /// unique to the pair. Counts window fills.
    struct Fake {
        blocks: u64,
        windows: Windows,
        fills: u64,
        lookups: u64,
    }

    impl Fake {
        fn hash(&self, file: usize, block: u64) -> BlockHash {
            let mut sum = [0; 8];
            sum[..4].copy_from_slice(&((file / 2) as u32).to_le_bytes());
            sum[4..].copy_from_slice(&(block as u32).to_le_bytes());
            BlockHash::Data(Checksum::from_stored(&sum))
        }
    }

    impl BlockSource for Fake {
        type Error = ();
        fn visit(
            &mut self,
            file: FileInfo,
            each: &mut dyn FnMut(HashSpan),
        ) -> Result<(), ReadError<()>> {
            for block in 0..self.blocks {
                let hash = self.hash(file.id.0, block);
                each(HashSpan { hash, blocks: 1 });
            }
            Ok(())
        }
        fn block(&mut self, file: plan::FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
            self.lookups += 1;
            let key = (file.0, index / WINDOW);
            if self.windows.get(key).is_none() {
                self.fills += 1;
                let first = key.1 * WINDOW;
                let window = (first..(first + WINDOW).min(self.blocks))
                    .map(|b| self.hash(file.0, b))
                    .collect();
                self.windows.insert(key, window);
            }
            Ok(self.windows.get(key).unwrap()[(index % WINDOW) as usize])
        }
    }

    /// Window fills per lookup when `pairs` file pairs sharing `blocks`
    /// blocks are extended together, every hash indexed.
    fn fills_per_lookup(pairs: usize, blocks: u64) -> f64 {
        let compat = Compat {
            owner: Some(0),
            nodatasum: false,
        };
        let files: Vec<FileInfo> = (0..2 * pairs)
            .map(|i| FileInfo {
                id: plan::FileId(i),
                size: blocks * 4096,
                compat,
            })
            .collect();
        let options = extent::Options {
            block_size: 4096,
            min_size: 128 << 10,
            policy: SamplingPolicy::new(if blocks > 256 { 64 } else { 4 }).unwrap(),
            max_entries: 1 << 24,
        };
        let mut fake = Fake {
            blocks,
            windows: Windows::default(),
            fills: 0,
            lookups: 0,
        };
        let mut classes = 0;
        extent::find(&files, options, &mut fake, |_| classes += 1).unwrap();
        assert!(
            classes * 100 >= pairs * 99,
            "{classes} of {pairs} pairs found"
        );
        fake.fills as f64 / fake.lookups as f64
    }

    /// More pairs extending at once than the cache holds windows: fills
    /// stay a small fraction of lookups.
    #[test]
    fn window_fills_stay_bounded_however_many_pairs_extend_at_once() {
        let rate = fills_per_lookup(2 * WINDOWS, 64);
        assert!(rate < 0.05, "{rate} fills per lookup");
    }

    /// The reviewer's setup: 2048 and 4096 pairs sharing 2 MiB.
    #[test]
    #[ignore = "measurement; run with --ignored --nocapture"]
    fn window_fills_measurement() {
        for pairs in [2048, 4096] {
            println!(
                "{pairs} pairs: {} fills/lookup",
                fills_per_lookup(pairs, 512)
            );
        }
    }
}

//! Extent-level (partial-file) nomination, root mode (docs/design.md
//! "Nominate": extent-level; "Confirm"). Every file that could take part is
//! streamed once through the sampled matcher of [`crate::extent`]; its
//! classes of equal ranges are confirmed by content and modelled together
//! with the whole-file classes.
//!
//! 1. **Survey** each file at least `--min-size` long: reopened, its marker
//!    checked against the walk's, its extent items read (without allocation
//!    generations), its `NODATASUM` flag. Files laid out the same way are
//!    then told apart by their identified layouts ([`Layout::reuse_key`]):
//!    a file whose extents are exactly another's (a snapshot's unchanged
//!    copy, a reflink) is a *mirror*. Only the first of each such set is
//!    matched; the others join its classes at the same offsets once those
//!    are confirmed. Files of a compatibility that has no possible
//!    destination are not matched at all.
//! 2. **Match.** The matcher streams each file's block hashes and looks up
//!    neighbouring blocks on demand ([`Source`]). Hashes come from
//!    `GET_CSUMS` where the kernel has stored csums, else from reading
//!    (compressed, `NODATASUM`, zero csums, the partial EOF block). Every
//!    stream and every lookup window is bracketed by the file's content
//!    marker; a file that changes or can't be read is invalidated, which
//!    only drops its own matches.
//! 3. **Classes.** Each class keeps the members whose layouts could be read
//!    again (with generations, for the model). It is dropped if no member
//!    (or mirror) may be a destination, or if it only restates a whole-file
//!    class (same files, same offsets). Sub-ranges where every member
//!    already references the same bytes are cut out: nothing can be
//!    retired there, so they are neither read nor modelled.
//! 4. **Confirm** (the triage before it is the whole-file one, in
//!    [`super::scan_with`]): each member a plan could use is digested,
//!    members are split by digest, and each part becomes a
//!    [`crate::extent::Confirmed`], the only way to an [`EqualRun`]. With a
//!    weak csum the digest is the keyed BLAKE3 of the range's bytes; with a
//!    strong one, a BLAKE3 of the range's native block hashes, derived
//!    again. Members referencing the same bytes as one already digested
//!    (same identified allocations and offsets, data csums) share its
//!    digest.
//!
//! [`EqualRun`]: crate::plan::EqualRun

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::Advice;

use super::fingerprint::{self, READ_CHUNK, Reader, read_exact_at};
use super::layout::{Layout, Place, Span};
use super::model::Run;
use super::{
    Code, ConfirmKey, ContentMarker, ExtentOptions, Phase, Problem, SamplingReport, Scanner, Seen,
    Stage,
};
use crate::csum::{self, Checksum};
use crate::extent::{
    self, BlockHash, BlockSource, Candidate, FileInfo, FileIssue, HashSpan, ReadError,
};
use crate::plan::{self, Compat, FilePos, Role};
use crate::sys::{self, CsumRangeKind, FiemapFlags, FsInfo};
use crate::walk;

/// Blocks per lookup window: their hashes are fetched together (one
/// `GET_CSUMS` call, or one read) and kept together.
const WINDOW: u64 = 256;
/// Lookup windows kept (each at most `WINDOW` hashes of 34 bytes: about
/// 35 MiB in all).
const WINDOWS: usize = 4096;
/// Blocks hashed per step while streaming a file.
const STREAM_CHUNK: u64 = 4096;
/// Classes of up to this many copies get a run per pair of copies; of up to
/// this many groups of distinct copies, a run per copy and group
/// ([`runs_of`]).
const CLIQUE_COPIES: usize = 32;
const CLIQUE_GROUPS: usize = 16;
/// Classes with more members than this keep their already-shared
/// sub-ranges: finding them costs members × extents.
const CUT_MEMBERS: u64 = 64;

/// A file the matcher may see, as surveyed.
#[derive(Clone, Copy)]
struct Entry {
    id: walk::FileId,
    role: Role,
    compat: Compat,
    marker: ContentMarker,
}

/// A member of a class, with what the model and confirmation need: its
/// layout read after matching, with allocation generations.
pub(super) struct PartialFile {
    pub role: Role,
    pub compat: Compat,
    pub marker: ContentMarker,
    pub layout: Layout,
}

/// What extent-level matching found, before confirmation.
pub(super) struct Partial {
    /// Matcher file `i` is inventory file `ids[i]`.
    ids: Vec<walk::FileId>,
    /// Every member of a class, and every mirror of one.
    pub files: BTreeMap<walk::FileId, PartialFile>,
    /// A matched file's mirrors: files with exactly its extents, matched
    /// through it.
    mirrors: HashMap<walk::FileId, Vec<walk::FileId>>,
    /// Classes in matcher ids, ready to confirm.
    pub classes: Vec<Candidate>,
    /// Each matched file's (and mirror's) written blocks, and the unobserved
    /// rest of a failed stream: what its lost matches could retire at most.
    written: HashMap<walk::FileId, u128>,
    /// Files whose matches the matcher itself reports uncertain (selection
    /// or closure).
    uncertain: HashSet<walk::FileId>,
}

impl Partial {
    fn empty() -> Partial {
        Partial {
            ids: Vec::new(),
            files: BTreeMap::new(),
            mirrors: HashMap::new(),
            classes: Vec::new(),
            written: HashMap::new(),
            uncertain: HashSet::new(),
        }
    }

    /// The report's loss accounting, given the files `left` out so far: a
    /// file left out after matching (changed while its layout or ranges
    /// were read again) loses its matches as one invalidated while matched
    /// does.
    fn account(&self, left: &HashSet<walk::FileId>, report: &mut SamplingReport) {
        let lost = |f: &walk::FileId| left.contains(f) || self.uncertain.contains(f);
        report.invalidated_files = self.written.keys().filter(|f| left.contains(f)).count() as u64;
        report.uncertain_blocks = (self.written.iter())
            .filter(|(f, _)| lost(f))
            .map(|(_, &blocks)| blocks)
            .sum();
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

    /// The class's members, mirrors included, unconfirmed: what the
    /// provisional plan models.
    pub fn provisional_run(&self, class: &Candidate) -> Run {
        Run {
            members: class.members().flat_map(|m| self.expanded(m)).collect(),
            len: class.len_bytes(),
        }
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
        let mut report = SamplingReport {
            options,
            files: 0,
            mirrors: 0,
            counts: None,
            invalidated_files: 0,
            uncertain_files: 0,
            uncertain_blocks: 0,
            failed: None,
            classes: 0,
            runs: 0,
        };
        let (entries, mirror_entries) = self.survey_partial(seen);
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
            block_size: self.block(),
            min_size: options.min_size,
            policy: options.policy,
            max_entries: options.max_entries,
        };
        let mut found = Vec::new();
        let mut source = Source {
            zero: self.zero_csum(),
            scanner: self,
            entries: &entries,
            windows: Windows::default(),
            failed: HashMap::new(),
        };
        let coverage = extent::find(&infos, matcher, &mut source, |c| found.push(c));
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
        report.uncertain_files = (coverage.files.iter())
            .filter(|f| f.selection_uncertain || f.closure_uncertain)
            .count() as u64;
        report.classes = found.len() as u64;
        // Coverage lists files in id order: entry order.
        let mut written = HashMap::new();
        let mut uncertain = HashSet::new();
        for (entry, f) in entries.iter().zip(&coverage.files) {
            let blocks = f.written_blocks + f.unobserved_blocks;
            let mirrored = mirror_entries.get(&entry.id).map_or(&[][..], Vec::as_slice);
            for id in std::iter::once(entry.id).chain(mirrored.iter().map(|m| m.id)) {
                written.insert(id, blocks);
                if f.selection_uncertain || f.closure_uncertain {
                    uncertain.insert(id);
                }
            }
        }
        report.counts = Some(coverage.counts);

        let mut partial = Partial {
            ids: entries.iter().map(|e| e.id).collect(),
            files: BTreeMap::new(),
            mirrors,
            classes: Vec::new(),
            written,
            uncertain,
        };
        // A class can only retire something with a possible destination.
        let roles: HashMap<walk::FileId, Role> = (entries.iter())
            .chain(mirror_entries.values().flatten())
            .map(|e| (e.id, e.role))
            .collect();
        found.retain(|c| {
            (c.members()).any(|m| partial.expanded(m).any(|(f, _)| roles[&f] == Role::Both))
        });
        self.read_layouts(&mut partial, &entries, &mirror_entries, &found);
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
            partial
                .classes
                .extend(unshared(&partial, class, self.block()));
        }
        partial.account(&self.left, &mut report);
        (partial, report)
    }

    /// Step 1: the files to match, in walk order, and the mirrors of each.
    fn survey_partial(&mut self, seen: &[Seen]) -> (Vec<Entry>, HashMap<walk::FileId, Vec<Entry>>) {
        let mut surveyed: Vec<(Entry, Option<[u8; 32]>)> = Vec::new();
        for s in seen {
            if self.cancel_now() {
                return (Vec::new(), HashMap::new());
            }
            if self.left.contains(&s.id) {
                continue;
            }
            match self.survey_extent(s) {
                Ok(entry) => surveyed.push(entry),
                Err(problem) => self.leave_out(s.id, problem),
            }
            self.observer.progress(Phase::Fingerprint, &self.stats);
        }
        // Only compatibilities with a possible destination take part.
        let useful: HashSet<Compat> = (surveyed.iter())
            .filter(|(e, _)| e.role == Role::Both)
            .map(|(e, _)| e.compat)
            .collect();
        surveyed.retain(|(e, _)| useful.contains(&e.compat));

        // Same extent items (unidentified): perhaps mirrors. Telling needs
        // the allocations' generations, read only for these.
        let mut alike: HashMap<(Compat, [u8; 32]), Vec<usize>> = HashMap::new();
        for (i, (e, key)) in surveyed.iter().enumerate() {
            if let Some(key) = key {
                alike.entry((e.compat, *key)).or_default().push(i);
            }
        }
        let mut mirror_of: HashMap<usize, usize> = HashMap::new();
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
        for (i, (entry, _)) in surveyed.iter().enumerate() {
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
        self.hook(Stage::Survey, seen.id);
        let (fd, stat) = self.reopen(seen.id)?;
        let fd = fd.as_fd();
        let marker = ContentMarker::of(&stat);
        if (marker, stat.uid) != (seen.marker, seen.uid) {
            return Err(Code::Changed.into());
        }
        let identity = self.inventory.file(seen.id).identity;
        let block = self.block();
        let layout = Layout::from_items_unidentified(fd, identity.subvol, identity.ino, block)?;
        if super::amplified(&layout, marker.size, block) {
            return Err(Code::Amplified.into());
        }
        let nodatasum = fingerprint::is_nodatasum(fd, block)?;
        let entry = Entry {
            id: seen.id,
            role: seen.role,
            compat: Compat {
                owner: (!self.options.cross_owner).then_some(stat.uid),
                nodatasum,
            },
            marker,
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
        let fd = self.reopen_unchanged(id, marker)?;
        let identity = self.inventory.file(id).identity;
        let layout = Layout::from_items(fd.as_fd(), identity.subvol, identity.ino, self.block())?;
        if ContentMarker::of(&sys::statx(fd.as_fd())?) != marker {
            return Err(Code::Changed.into());
        }
        Ok(layout)
    }

    /// Reads the layouts of the classes' members and their mirrors. A
    /// mirror whose extents are no longer exactly its file's is dropped (it
    /// was matched as that file, so it can't stand on its own).
    fn read_layouts(
        &mut self,
        partial: &mut Partial,
        entries: &[Entry],
        mirror_entries: &HashMap<walk::FileId, Vec<Entry>>,
        classes: &[Candidate],
    ) {
        let members: BTreeSet<usize> = (classes.iter())
            .flat_map(|c| c.members().map(|m| m.file.0))
            .collect();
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
            let mut kept = Vec::new();
            for mirror in mirror_entries.get(&entry.id).map_or(&[][..], Vec::as_slice) {
                match self.layout_unchanged(mirror.id, mirror.marker) {
                    Ok(theirs)
                        if theirs.reuse_key(false).is_some()
                            && theirs.reuse_key(false) == layout.reuse_key(false) =>
                    {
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
                    Ok(_) => {}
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
        let zeros = vec![0; self.block() as usize];
        csum::compute(self.fs.csum_type, &zeros).expect("scan checks the csum type first")
    }

    /// Step 4 for every class of `partial`: the confirmed runs, with
    /// mirrors. Members of files left out meanwhile (changed, say) are
    /// dropped from every run, including runs confirmed before they were.
    pub(super) fn confirm_partial(
        &mut self,
        partial: &Partial,
        key: Option<ConfirmKey>,
        report: &mut SamplingReport,
    ) -> Vec<Run> {
        let mut memo = HashMap::new();
        let mut runs = Vec::new();
        for class in &partial.classes {
            if self.cancel_now() {
                return Vec::new();
            }
            runs.extend(self.confirm_class(partial, class, key.as_ref(), &mut memo));
        }
        runs.retain_mut(|run| {
            run.members.retain(|(f, _)| !self.left.contains(f));
            run.members.len() >= 2
        });
        report.runs = runs.len() as u64;
        partial.account(&self.left, report);
        runs
    }

    /// One class, split by content. Only the members a plan could use are
    /// read: as in whole-file confirmation, a class modelled as a star
    /// ([`runs_of`]) is around its first copy (all have only written data
    /// here), so unless that hub may be a destination, members that may not
    /// be one are left out unread.
    fn confirm_class(
        &mut self,
        partial: &Partial,
        class: &Candidate,
        key: Option<&ConfirmKey>,
        memo: &mut HashMap<[u8; 32], [u8; 32]>,
    ) -> Vec<Run> {
        let len = class.len_bytes();
        let role = |f: walk::FileId| partial.files[&f].role;
        let groups = copy_groups(partial, class.members(), len);
        // Pairwise runs let any copy serve any destination: read them all.
        // A star's members serve only its hub: unless the hub may be a
        // destination, read only it and the possible destinations.
        let hub = groups[0][0];
        let copies: usize = groups.iter().map(Vec::len).sum();
        let pairwise = copies <= CLIQUE_COPIES || groups.len() <= CLIQUE_GROUPS;
        let hub_destination = pairwise || role(hub.0) == Role::Both;
        let mut digests: HashMap<FilePos, [u8; 32]> = HashMap::new();
        for member in class.members() {
            let id = partial.walk_id(member);
            if self.left.contains(&id) || self.cancel_now() {
                continue;
            }
            let useful = hub_destination
                || partial
                    .expanded(member)
                    .any(|(f, offset)| (f, offset) == hub || role(f) == Role::Both);
            if !useful {
                self.stats.confirm_skipped += 1;
                continue;
            }
            match self.range_digest(partial, id, member.offset, len, key, memo) {
                Ok(digest) => {
                    digests.insert(member, digest);
                }
                Err(problem) => self.leave_out(id, problem),
            }
            self.observer.progress(Phase::Confirm, &self.stats);
        }
        let mut by_content: BTreeMap<[u8; 32], BTreeSet<FilePos>> = BTreeMap::new();
        for (&member, &digest) in &digests {
            by_content.entry(digest).or_default().insert(member);
        }
        let mut runs = Vec::new();
        for members in by_content.values().filter(|m| m.len() >= 2) {
            let Some(part) = class.retain(|m| members.contains(&m)) else {
                continue;
            };
            let confirmed = extent::confirm(part, |m, _| Ok::<_, Cancelled>(digests[&m]));
            if let Ok(Some(confirmed)) = confirmed {
                runs.extend(runs_of(partial, confirmed.into_equal_run()));
            }
        }
        runs
    }

    /// The confirmation digest of `len` bytes of `id` from `offset`: keyed
    /// BLAKE3 of the bytes under `key`, or without one (a strong csum) a
    /// BLAKE3 of their native block hashes. A range referencing exactly
    /// the bytes of one digested before (same identified allocations and
    /// offsets, data csums) has its digest.
    fn range_digest(
        &mut self,
        partial: &Partial,
        id: walk::FileId,
        offset: u64,
        len: u64,
        key: Option<&ConfirmKey>,
        memo: &mut HashMap<[u8; 32], [u8; 32]>,
    ) -> Result<[u8; 32], Problem> {
        let file = &partial.files[&id];
        let physical = physical_key(&file.layout, file.compat.nodatasum, offset, len);
        if let Some(digest) = physical.and_then(|k| memo.get(&k)) {
            self.stats.confirm_shortcuts += 1;
            return Ok(*digest);
        }
        self.hook(Stage::Confirm, id);
        let fd = self.reopen_unchanged(id, file.marker)?;
        let fd = fd.as_fd();
        let digest = match key {
            Some(key) => {
                let read = &mut self.stats.confirm_bytes_read;
                keyed_digest(fd, offset, len, key, read)?
            }
            None => {
                let zero = self.zero_csum();
                let read = &mut self.stats.confirm_bytes_read;
                native_digest(fd, file, &self.fs, zero, offset, len, read)?
            }
        };
        if ContentMarker::of(&sys::statx(fd)?) != file.marker {
            return Err(Code::Changed.into());
        }
        if let Some(k) = physical {
            memo.insert(k, digest);
        }
        Ok(digest)
    }
}

/// The planner's runs for a confirmed class: two-member runs where that
/// stays small.
///
/// The planner treats a run as a star around one member and fixes its edges
/// for every round, while rounds (and other classes) change which copies
/// share bytes: a copy redirected onto the hub, or onto another class's
/// copy, may then need an edge the star never had, which a later run, laying
/// the class out anew, would have (P5). So:
///
/// - up to [`CLIQUE_COPIES`] copies (members and their mirrors), a run for
///   every pair: any copy can take its data from any other, whatever is
///   shared when;
/// - beyond that, copies are grouped by the bytes they reference
///   ([`physical_key`]: mirrors, ranges already shared); up to
///   [`CLIQUE_GROUPS`] groups, every copy pairs with every group's first
///   copy (its own group's too): at most that many runs per copy;
/// - beyond that, one star of the groups' first copies, each other copy
///   paired with its group's first and with the hub (the hub's group with
///   the next first): linear, with the star's limits (docs/design.md
///   "Nominate"), and no convergence promise.
///
/// Every run is as equal as the confirmed class: a copy holds its group's
/// bytes.
fn runs_of(partial: &Partial, run: plan::EqualRun) -> Vec<Run> {
    let len = run.len;
    let groups = copy_groups(partial, run.members.iter().copied(), len);
    // All the same bytes already: nothing to retire.
    if groups.len() < 2 {
        return Vec::new();
    }
    let pair = |a, b| Run {
        members: vec![a, b],
        len,
    };
    let copies: Vec<(walk::FileId, u64)> = groups.iter().flatten().copied().collect();
    let mut runs = Vec::new();
    if copies.len() <= CLIQUE_COPIES {
        for (i, &a) in copies.iter().enumerate() {
            runs.extend(copies[i + 1..].iter().map(|&b| pair(a, b)));
        }
        return runs;
    }
    let firsts: Vec<(walk::FileId, u64)> = groups.iter().map(|g| g[0]).collect();
    for group in &groups {
        runs.extend(group[1..].iter().map(|&copy| pair(copy, group[0])));
    }
    if groups.len() <= CLIQUE_GROUPS {
        for (i, group) in groups.iter().enumerate() {
            for later in &groups[i + 1..] {
                runs.extend(group.iter().map(|&copy| pair(copy, later[0])));
                runs.extend(later[1..].iter().map(|&copy| pair(group[0], copy)));
            }
        }
        return runs;
    }
    runs.push(Run {
        members: firsts.clone(),
        len,
    });
    for (i, group) in groups.iter().enumerate() {
        let link = if i == 0 { firsts[1] } else { firsts[0] };
        runs.extend(group[1..].iter().map(|&copy| pair(copy, link)));
    }
    runs
}

/// The copies of a class's `members` (they and their mirrors) in walk order,
/// grouped by the bytes their `len` bytes reference; groups in order of
/// their first copies.
fn copy_groups(
    partial: &Partial,
    members: impl Iterator<Item = FilePos>,
    len: u64,
) -> Vec<Vec<(walk::FileId, u64)>> {
    let mut copies: Vec<(walk::FileId, u64)> = members.flat_map(|m| partial.expanded(m)).collect();
    copies.sort_unstable();
    let mut groups: Vec<Vec<(walk::FileId, u64)>> = Vec::new();
    let mut by_bytes: HashMap<[u8; 32], usize> = HashMap::new();
    for (id, offset) in copies {
        let file = &partial.files[&id];
        let key = physical_key(&file.layout, file.compat.nodatasum, offset, len);
        match key.and_then(|k| by_bytes.get(&k)) {
            Some(&g) => groups[g].push((id, offset)),
            None => {
                if let Some(k) = key {
                    by_bytes.insert(k, groups.len());
                }
                groups.push(vec![(id, offset)]);
            }
        }
    }
    groups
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

/// The bytes `[offset, offset + len)` of a file reference, as a key equal
/// for ranges referencing exactly the same bytes: written data of
/// identified allocations, at the same offsets into them, throughout; and
/// data csums, so those bytes never change in place. `None` otherwise.
fn physical_key(layout: &Layout, nodatasum: bool, offset: u64, len: u64) -> Option<[u8; 32]> {
    if nodatasum {
        return None;
    }
    let end = offset.checked_add(len)?;
    let mut hasher = blake3::Hasher::new_derive_key("clarified 2026-10-01 physical range v1");
    hasher.update(&len.to_le_bytes());
    let mut at = offset;
    let first = layout.extents.partition_point(|e| e.end() <= offset);
    for e in &layout.extents[first..] {
        if at >= end {
            break;
        }
        if e.offset > at || e.prealloc {
            return None;
        }
        let Place::Item {
            alloc,
            offset: into,
        } = e.place
        else {
            return None;
        };
        let generation = alloc.generation?;
        let stop = e.end().min(end);
        hasher.update(&(at - offset).to_le_bytes());
        hasher.update(&(stop - at).to_le_bytes());
        hasher.update(&alloc.disk_bytenr.to_le_bytes());
        hasher.update(&alloc.disk_num_bytes.to_le_bytes());
        hasher.update(&generation.to_le_bytes());
        hasher.update(&(into + (at - e.offset)).to_le_bytes());
        at = stop;
    }
    (at >= end).then(|| *hasher.finalize().as_bytes())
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
    if class.member_count() > CUT_MEMBERS {
        return vec![class];
    }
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

/// Keyed BLAKE3 of the range's bytes (and its length). Pages read stay
/// cached: the kernel compares the same bytes at apply.
fn keyed_digest(
    fd: BorrowedFd<'_>,
    offset: u64,
    len: u64,
    key: &ConfirmKey,
    bytes_read: &mut u64,
) -> Result<[u8; 32], Problem> {
    let mut hasher = blake3::Hasher::new_keyed(&key.0);
    hasher.update(b"range");
    hasher.update(&len.to_le_bytes());
    let mut buf = Vec::new();
    let mut at = offset;
    let end = offset + len;
    while at < end {
        let n = (end - at).min(READ_CHUNK as u64) as usize;
        buf.resize(n, 0);
        read_exact_at(fd, &mut buf, at)?;
        hasher.update(&buf);
        *bytes_read += n as u64;
        at += n as u64;
    }
    Ok(*hasher.finalize().as_bytes())
}

/// BLAKE3 of the range's native block hashes (and its length), derived
/// again: under a collision-resistant csum, as strong as the bytes'.
fn native_digest(
    fd: BorrowedFd<'_>,
    file: &PartialFile,
    fs: &FsInfo,
    zero: Checksum,
    offset: u64,
    len: u64,
    bytes_read: &mut u64,
) -> Result<[u8; 32], Problem> {
    let block = u64::from(fs.sectorsize);
    let mut hasher = blake3::Hasher::new_derive_key("clarified 2026-10-01 native range v1");
    hasher.update(&len.to_le_bytes());
    let (first, last) = (offset / block, (offset + len).div_ceil(block));
    let mut out = Vec::new();
    let mut at = first;
    while at < last {
        let count = STREAM_CHUNK.min(last - at);
        out.clear();
        let source = HashSource {
            fd,
            size: file.marker.size,
            nodatasum: file.compat.nodatasum,
            fs,
            zero,
        };
        source.hashes(at, count, bytes_read, &mut out)?;
        for hash in &out {
            match hash {
                BlockHash::Data(sum) => hasher.update(&[1]).update(sum.as_bytes()),
                BlockHash::Zero => hasher.update(&[0]),
                BlockHash::Unwritten => hasher.update(&[2]),
            };
        }
        at += count;
    }
    Ok(*hasher.finalize().as_bytes())
}

/// One open file's blocks in the matcher's hash domain.
struct HashSource<'a> {
    fd: BorrowedFd<'a>,
    size: u64,
    nodatasum: bool,
    fs: &'a FsInfo,
    /// The native csum of an all-zero block.
    zero: Checksum,
}

impl HashSource<'_> {
    /// Appends the hashes of blocks `[first, first + count)` (all below
    /// EOF) to `out`: holes and prealloc are [`BlockHash::Unwritten`];
    /// written data is its native csum, from `GET_CSUMS` where stored, else
    /// computed from the bytes read (compressed or `NODATASUM` data, zero
    /// csums, and the partial EOF block, over exactly its visible bytes);
    /// written zeros are [`BlockHash::Zero`] (a stored csum equal to the
    /// zero block's counts as zeros, consistently for a file that doesn't
    /// change). The caller brackets the call with the file's marker.
    fn hashes(
        &self,
        first: u64,
        count: u64,
        bytes_read: &mut u64,
        out: &mut Vec<BlockHash>,
    ) -> Result<(), Problem> {
        let block = u64::from(self.fs.sectorsize);
        let start = first * block;
        let end = ((first + count) * block).min(self.size.next_multiple_of(block));
        let before = out.len();
        let mut reader = Reader::new(self.fd, self.size, bytes_read);
        if self.nodatasum {
            self.read_unsummed(start, end, &mut reader, out)?;
        } else {
            self.stored(start, end, &mut reader, out)?;
        }
        if (out.len() - before) as u64 != count {
            // The ranges the kernel described don't tile the request.
            return Err(Code::Changed.into());
        }
        Ok(())
    }

    fn hash_bytes(&self, bytes: &[u8]) -> BlockHash {
        if bytes.iter().all(|&b| b == 0) {
            BlockHash::Zero
        } else {
            let sum = csum::compute(self.fs.csum_type, bytes);
            BlockHash::Data(sum.expect("scan checks the csum type first"))
        }
    }

    /// Data csums: `GET_CSUMS`, reading only where it has no usable csum.
    fn stored(
        &self,
        start: u64,
        end: u64,
        reader: &mut Reader<'_, '_>,
        out: &mut Vec<BlockHash>,
    ) -> Result<(), Problem> {
        use CsumRangeKind::{Csums, Encoded, Inline, NoDataSum, Unknown, Zeroed};
        let block = u64::from(self.fs.sectorsize);
        let span = Span {
            start,
            end,
            pieces: 1,
        };
        let buffer = fingerprint::buffer_len(&span, self.fs);
        let mut ranges = sys::get_csums_with_buffer(self.fd, start, end - start, buffer)?;
        while let Some(range) = ranges.next()? {
            match range.kind {
                Zeroed => {
                    let n = range.length / block;
                    out.extend(std::iter::repeat_n(BlockHash::Unwritten, n as usize));
                    continue;
                }
                Csums
                | Encoded {
                    encrypted: false, ..
                } => {}
                // NODATASUM only changes while a file has no data.
                NoDataSum => return Err(Code::Changed.into()),
                Inline { .. } => return Err(Code::Inline.into()),
                Encoded {
                    encrypted: true, ..
                }
                | Unknown(_) => return Err(Code::Unsupported.into()),
            }
            let range_end = range.offset + range.length;
            let mut stored = range.csums();
            let mut offset = range.offset;
            while offset < range_end {
                let whole = offset + block <= self.size;
                let hash = match stored.next() {
                    Some(sum) if whole && sum.iter().any(|&b| b != 0) => {
                        let sum = Checksum::from_stored(sum);
                        if sum == self.zero {
                            BlockHash::Zero
                        } else {
                            BlockHash::Data(sum)
                        }
                    }
                    _ => {
                        // Read ahead only where no block has a csum.
                        let ahead = if range.kind == Csums {
                            offset + block
                        } else {
                            range_end
                        };
                        self.hash_bytes(reader.block(offset, block, ahead)?)
                    }
                };
                out.push(hash);
                offset += block;
            }
        }
        Ok(())
    }

    /// `NODATASUM` data, where `GET_CSUMS` can't tell holes from data:
    /// FIEMAP says which blocks are written, and those are read.
    fn read_unsummed(
        &self,
        start: u64,
        end: u64,
        reader: &mut Reader<'_, '_>,
        out: &mut Vec<BlockHash>,
    ) -> Result<(), Problem> {
        let block = u64::from(self.fs.sectorsize);
        let unwritten = |out: &mut Vec<BlockHash>, from: u64, to: u64| {
            out.extend(std::iter::repeat_n(
                BlockHash::Unwritten,
                ((to - from) / block) as usize,
            ));
        };
        let mut at = start;
        for e in sys::fiemap(self.fd, start, end - start)? {
            let has = |flag| e.flags.contains(flag);
            if has(FiemapFlags::DATA_INLINE) {
                return Err(Code::Inline.into());
            }
            if has(FiemapFlags::DELALLOC) || has(FiemapFlags::UNKNOWN) {
                return Err(Code::Changed.into());
            }
            if has(FiemapFlags::DATA_ENCRYPTED) {
                return Err(Code::Unsupported.into());
            }
            let e_end = e.logical.saturating_add(e.length);
            let (s, t) = (e.logical.max(at), e_end.min(end));
            if t <= s {
                continue;
            }
            if !(s.is_multiple_of(block) && (t.is_multiple_of(block) || t == end)) {
                return Err(Code::Unsupported.into());
            }
            unwritten(out, at, s);
            if has(FiemapFlags::UNWRITTEN) {
                unwritten(out, s, t);
            } else {
                let mut offset = s;
                while offset < t {
                    out.push(self.hash_bytes(reader.block(offset, block, t)?));
                    offset += block;
                }
            }
            at = t;
        }
        if at < end {
            unwritten(out, at, end);
        }
        Ok(())
    }
}

/// Why a stream stopped.
enum Stop {
    File(Problem),
    Cancelled,
}

impl From<Problem> for Stop {
    fn from(problem: Problem) -> Stop {
        Stop::File(problem)
    }
}

impl From<Code> for Stop {
    fn from(code: Code) -> Stop {
        Stop::File(code.into())
    }
}

/// A stream's spans, runs of one hash merged, handed on as they end.
struct Spans<'e> {
    each: &'e mut dyn FnMut(HashSpan),
    span: Option<HashSpan>,
}

impl Spans<'_> {
    fn push(&mut self, hash: BlockHash, blocks: u64) {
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
}

impl Source<'_, '_> {
    fn hash_source<'f>(&'f self, fd: BorrowedFd<'f>, entry: Entry) -> HashSource<'f> {
        HashSource {
            fd,
            size: entry.marker.size,
            nodatasum: entry.compat.nodatasum,
            fs: &self.scanner.fs,
            zero: self.zero,
        }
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

    /// File `i`'s whole sequence, holes and preallocation as counts: the
    /// layout says where data is, so a huge sparse file costs its data and
    /// extents, not its size.
    fn stream(&mut self, i: usize, each: &mut dyn FnMut(HashSpan)) -> Result<(), Stop> {
        let entry = self.entries[i];
        let fd = self.scanner.reopen_unchanged(entry.id, entry.marker)?;
        let fd = fd.as_fd();
        // Discovery reads shouldn't push useful pages out of the cache.
        rustix::fs::fadvise(fd, 0, None, Advice::NoReuse).map_err(Problem::from)?;
        let block = u64::from(self.scanner.fs.sectorsize);
        let identity = self.scanner.inventory.file(entry.id).identity;
        let layout = Layout::from_items_unidentified(fd, identity.subvol, identity.ino, block)?;
        let end = entry.marker.size.next_multiple_of(block);
        let mut spans = Spans { each, span: None };
        let mut out = Vec::new();
        let mut at = 0;
        for data in layout.data_spans(end) {
            spans.push(BlockHash::Unwritten, (data.start - at) / block);
            let (mut first, stop) = (data.start / block, data.end / block);
            while first < stop {
                if self.scanner.cancel_now() {
                    return Err(Stop::Cancelled);
                }
                let count = STREAM_CHUNK.min(stop - first);
                out.clear();
                let mut read = 0;
                let hashed =
                    (self.hash_source(fd, entry)).hashes(first, count, &mut read, &mut out);
                self.scanner.stats.extent_bytes_read += read;
                hashed?;
                for &hash in &out {
                    spans.push(hash, 1);
                }
                first += count;
            }
            at = data.end;
        }
        spans.push(BlockHash::Unwritten, (end - at) / block);
        spans.finish();
        self.scanner.hook(Stage::Fingerprint, entry.id);
        if ContentMarker::of(&sys::statx(fd).map_err(Problem::from)?) != entry.marker {
            return Err(Code::Changed.into());
        }
        Ok(())
    }

    fn fill(&mut self, i: usize, window: u64) -> Result<Vec<BlockHash>, Problem> {
        let entry = self.entries[i];
        let fd = self.scanner.reopen_unchanged(entry.id, entry.marker)?;
        let fd = fd.as_fd();
        rustix::fs::fadvise(fd, 0, None, Advice::NoReuse)?;
        let blocks = entry
            .marker
            .size
            .div_ceil(u64::from(self.scanner.fs.sectorsize));
        let first = window * WINDOW;
        let count = WINDOW.min(blocks - first);
        let mut out = Vec::with_capacity(count as usize);
        let mut read = 0;
        let hashed = (self.hash_source(fd, entry)).hashes(first, count, &mut read, &mut out);
        self.scanner.stats.extent_bytes_read += read;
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
        self.scanner
            .observer
            .progress(Phase::Fingerprint, &self.scanner.stats);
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
            self.scanner
                .observer
                .progress(Phase::Fingerprint, &self.scanner.stats);
        }
        Ok(hash)
    }
}

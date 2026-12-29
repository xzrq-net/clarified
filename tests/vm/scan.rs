//! From walk to planner model on real btrfs trees (docs/design.md
//! "Fingerprint", "Nominate", "Census input"). Every scenario
//! also feeds its model through the planner as an end-to-end sanity check.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clarified::csum::compute;
use clarified::plan::{self, Census, CensusRef, ExtentKind, Plan, Role};
use clarified::scan::{self, AllocIdentity, CensusGap, Code, Diagnostic, Options, Scan, Stage};
use clarified::sys::{
    CsumRangeKind, CsumType, DedupeDest, DedupeStatus, dedupe_range, get_csums, statx,
};
use clarified::walk::{self, Place, Scope, Tree, default_fd_budget};

use crate::fixture::{
    BLOCK, BLOCK_USIZE, Btrfs, Config, USER, as_user, compressible_bytes, next_tick, random_bytes,
};

/// A finished scan, with model files named by path relative to the mount.
pub struct Scanned {
    pub scan: Scan,
    pub mnt: PathBuf,
}

impl Scanned {
    /// Model file `file`'s path, relative to the mount point.
    pub fn rel(&self, file: plan::FileId) -> String {
        self.rel_of(self.scan.files[file.0])
    }

    fn rel_of(&self, id: walk::FileId) -> String {
        self.rel_path(&self.scan.inventory.path(id))
    }

    pub fn rel_path(&self, path: &[u8]) -> String {
        let path = PathBuf::from(OsStr::from_bytes(path));
        let rel = path.strip_prefix(&self.mnt).unwrap();
        rel.to_str().unwrap().to_owned()
    }

    fn file(&self, rel: &str) -> plan::FileId {
        let i = (0..self.scan.files.len())
            .find(|&i| self.rel(plan::FileId(i)) == rel)
            .unwrap_or_else(|| panic!("{rel} not in the model"));
        plan::FileId(i)
    }

    /// The model's equal runs as sorted member paths, each a whole file.
    pub fn classes(&self) -> Vec<Vec<String>> {
        let model = &self.scan.model;
        let mut classes: Vec<Vec<String>> = (model.equal.iter())
            .map(|run| {
                let mut names: Vec<String> = (run.members.iter())
                    .map(|m| {
                        assert_eq!(m.offset, 0);
                        assert_eq!(run.len, model.files[m.file.0].size);
                        self.rel(m.file)
                    })
                    .collect();
                names.sort();
                names
            })
            .collect();
        classes.sort();
        classes
    }

    fn plan(&self) -> Plan {
        let plan = plan::plan(&self.scan.model).unwrap();
        assert_eq!(plan.diagnostics, [], "the model is well formed");
        plan
    }

    /// Each planned group as its (destination, source) file pairs.
    fn planned(&self) -> Vec<Vec<(String, String)>> {
        let plan = self.plan();
        let groups = plan.groups.iter().map(|g| {
            let mut pairs: Vec<_> = (g.actions.iter())
                .map(|a| (self.rel(a.dst), self.rel(a.src)))
                .collect();
            pairs.dedup();
            pairs
        });
        groups.collect()
    }

    /// The census of the allocation behind `rel`'s extent at `offset`.
    fn census(&self, rel: &str, offset: u64) -> &Census {
        let model = &self.scan.model;
        let file = &model.files[self.file(rel).0];
        let extent = file.extents.iter().find(|e| e.offset == offset).unwrap();
        &model.allocations[extent.alloc.0].census
    }

    /// A `Listed` census with references named by path (`None` = outside).
    fn listed(&self, census: &Census) -> Vec<(Option<String>, u64)> {
        let Census::Listed(refs) = census else {
            panic!("{census:?}")
        };
        let mut named: Vec<_> = (refs.iter())
            .map(|r| match *r {
                CensusRef::File { file, offset } => (Some(self.rel(file)), offset),
                CensusRef::Outside => (None, 0),
            })
            .collect();
        named.sort();
        named
    }

    pub fn file_diagnostics(&self) -> Vec<(String, Code)> {
        let mut out: Vec<_> = (self.scan.diagnostics.iter())
            .map(|d| match *d {
                Diagnostic::File(left) => {
                    let path = self.scan.inventory.tree().path(left.place);
                    (self.rel_path(&path), left.code)
                }
                other => panic!("{other:?}"),
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

pub fn scan_with(fs: &Btrfs, paths: &[&str], options: Options) -> Scanned {
    let paths: Vec<PathBuf> = paths.iter().map(|p| fs.path(p)).collect();
    let scope = Scope::resolve(&paths, &[] as &[PathBuf]).unwrap();
    let scan = scan::scan(scope, default_fd_budget(), options).unwrap();
    Scanned {
        scan,
        mnt: fs.root().to_owned(),
    }
}

/// A scan that leaves no file out.
fn scan(fs: &Btrfs, paths: &[&str]) -> Scanned {
    let s = scan_with(fs, paths, Options::default());
    assert_eq!(s.scan.walk_diagnostics, []);
    assert_eq!(s.scan.diagnostics, []);
    s
}

pub fn strings(names: &[&[&str]]) -> Vec<Vec<String>> {
    let to_owned = |class: &&[&str]| class.iter().map(|s| s.to_string()).collect();
    names.iter().map(to_owned).collect()
}

fn pairs(groups: &[&[(&str, &str)]]) -> Vec<Vec<(String, String)>> {
    let to_owned = |g: &&[(&str, &str)]| {
        g.iter()
            .map(|(d, s)| (d.to_string(), s.to_string()))
            .collect()
    };
    groups.iter().map(to_owned).collect()
}

#[test]
fn identical_files_form_one_class() {
    let fs = Btrfs::new();
    let data = random_bytes(1, 16 * BLOCK_USIZE);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    fs.write("other_size", &data[..15 * BLOCK_USIZE]);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["a", "b", "c"]]));
    // The lone size is never opened.
    assert_eq!(s.scan.stats.fingerprinted, 3);
    assert_eq!(s.scan.stats.fingerprint_bytes_read, 0);
    for name in ["a", "b", "c"] {
        assert_eq!(
            s.listed(s.census(name, 0)),
            [(Some(name.to_string()), 0)],
            "{name}"
        );
    }
    for alloc in &s.scan.allocations {
        assert!(matches!(
            alloc,
            AllocIdentity::Extent {
                generation: Some(_),
                ..
            }
        ));
    }
    // Two copies retired onto the third (the lowest address is kept).
    let plan = s.plan();
    assert_eq!(plan.groups.len(), 2);
    assert!(plan.groups.iter().all(|g| g.round == 0));
    assert!(
        plan.groups
            .iter()
            .all(|g| g.retired_bytes == Some(16 * BLOCK))
    );
    let planned = s.planned();
    let source = &planned[0][0].1;
    let mut dsts: Vec<&str> = planned.iter().map(|g| g[0].0.as_str()).collect();
    dsts.sort();
    assert!(planned.iter().all(|g| g.len() == 1 && &g[0].1 == source));
    assert!(!dsts.contains(&source.as_str()) && dsts.len() == 2);
    let bytenr = |alloc: plan::AllocId| match s.scan.allocations[alloc.0] {
        AllocIdentity::Extent { disk_bytenr, .. } => disk_bytenr,
        other => panic!("{other:?}"),
    };
    let kept = bytenr(plan.groups[0].actions[0].src_alloc);
    let lowest = (0..s.scan.allocations.len())
        .map(|i| bytenr(plan::AllocId(i)))
        .min()
        .unwrap();
    assert_eq!(kept, lowest);
}

#[test]
fn one_byte_differences_form_no_class() {
    let fs = Btrfs::new();
    let data = random_bytes(2, 8 * BLOCK_USIZE + 300);
    fs.write("base", &data);
    for (name, at) in [
        ("start", 0),
        ("middle", data.len() / 2),
        ("end", data.len() - 1),
    ] {
        let mut changed = data.clone();
        changed[at] ^= 1;
        fs.write(name, &changed);
    }
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.scan.stats.fingerprinted, 4);
    assert_eq!(s.classes(), [] as [Vec<String>; 0]);
    assert!(s.scan.model.files.is_empty());
    assert_eq!(s.plan().groups, []);
}

#[test]
fn compressed_and_uncompressed_copies_match_without_reading_the_uncompressed() {
    let fs = Btrfs::new();
    let data = compressible_bytes(64 * BLOCK_USIZE);
    fs.write("plain", &data);
    fs.remount("compress-force=zstd");
    fs.write("packed", &data);
    fs.sync();
    let kind = |name| {
        let file = fs.open(name);
        let mut ranges = get_csums(file.as_fd(), 0, BLOCK).unwrap();
        ranges.next().unwrap().unwrap().kind
    };
    assert_eq!(kind("plain"), CsumRangeKind::Csums);
    assert!(matches!(
        kind("packed"),
        CsumRangeKind::Encoded {
            compressed: true,
            ..
        }
    ));

    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["packed", "plain"]]));
    // Only the compressed copy was read to fingerprint.
    assert_eq!(s.scan.stats.fingerprint_bytes_read, data.len() as u64);
    // The uncompressed allocation is the less efficient one: it goes.
    assert_eq!(s.planned(), pairs(&[&[("plain", "packed")]]));
}

#[test]
fn nodatasum_and_datasum_are_separate_classes() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["nodatasum"],
        ..Config::default()
    });
    let data = random_bytes(4, 4 * BLOCK_USIZE);
    fs.write("n1", &data);
    fs.write("n2", &data);
    fs.remount("datasum");
    fs.write("d1", &data);
    fs.write("d2", &data);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["d1", "d2"], &["n1", "n2"]]));
    for (name, nodatasum) in [("n1", true), ("n2", true), ("d1", false), ("d2", false)] {
        let file = &s.scan.model.files[s.file(name).0];
        assert_eq!(file.compat.nodatasum, nodatasum, "{name}");
    }
    // NODATASUM data has no csums: it was read to fingerprint.
    assert_eq!(s.scan.stats.fingerprint_bytes_read, 2 * data.len() as u64);
    let mut planned = s.planned();
    planned.sort();
    assert_eq!(planned.len(), 2);
    for group in planned {
        let (dst, src) = &group[0];
        assert_eq!(dst[..1], src[..1], "{group:?}");
    }
}

#[test]
fn owners_are_separate_unless_cross_owner() {
    let fs = Btrfs::new();
    let data = random_bytes(5, 4 * BLOCK_USIZE);
    fs.write("root", &data);
    fs.write("user", &data);
    fs.chown("user", USER, USER);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), [] as [Vec<String>; 0]);
    assert_eq!(s.scan.stats.fingerprinted, 0);

    let cross = Options {
        cross_owner: true,
        ..Options::default()
    };
    let s = scan_with(&fs, &["."], cross);
    assert_eq!(s.classes(), strings(&[&["root", "user"]]));
    assert!(s.scan.model.files.iter().all(|f| f.compat.owner.is_none()));
    assert_eq!(s.plan().groups.len(), 1);
}

#[test]
fn prealloc_inside_and_past_eof() {
    let fs = Btrfs::new();
    // Inside EOF: blocks 2..4 preallocated, vs the same as holes.
    let inside = random_bytes(6, 2 * BLOCK_USIZE);
    fs.fallocate("inside", 0, 4 * BLOCK, false);
    fs.write_at("inside", 0, &inside);
    fs.write("holes", &inside);
    OpenOptions::new()
        .write(true)
        .open(fs.path("holes"))
        .unwrap()
        .set_len(4 * BLOCK)
        .unwrap();
    // Past EOF (`fallocate -k`), vs none.
    let past = random_bytes(7, 2 * BLOCK_USIZE);
    fs.write("past", &past);
    fs.fallocate("past", 2 * BLOCK, 2 * BLOCK, true);
    fs.write("plain", &past);
    fs.sync();

    let s = scan(&fs, &["."]);
    assert_eq!(
        s.classes(),
        strings(&[&["holes", "inside"], &["past", "plain"]])
    );
    let extents = |name| {
        let file = &s.scan.model.files[s.file(name).0];
        let mut out: Vec<_> = (file.extents.iter())
            .map(|e| (e.offset / BLOCK, e.len / BLOCK, e.kind, e.alloc))
            .collect();
        out.sort_by_key(|e| e.0);
        out
    };
    let inside = extents("inside");
    let kinds: Vec<_> = inside.iter().map(|e| (e.0, e.1, e.2)).collect();
    assert_eq!(
        kinds,
        [(0, 2, ExtentKind::Data), (2, 2, ExtentKind::Prealloc)]
    );
    // The written part and the unwritten rest are one allocation.
    assert_eq!(inside[0].3, inside[1].3);
    let past = extents("past");
    let kinds: Vec<_> = past.iter().map(|e| (e.0, e.1, e.2)).collect();
    assert_eq!(
        kinds,
        [(0, 2, ExtentKind::Data), (2, 2, ExtentKind::Prealloc)]
    );
    assert_ne!(past[0].3, past[1].3);
    assert_eq!(s.scan.model.files[s.file("past").0].size, 2 * BLOCK);

    // "inside"'s allocation is pinned by its prealloc reference, so the hole
    // file is retired onto it; one of the other pair is retired.
    let plan = s.plan();
    let planned = s.planned();
    assert_eq!(planned.len(), 2);
    assert!(planned.contains(&vec![("holes".into(), "inside".into())]));
    assert!(
        planned.contains(&vec![("past".into(), "plain".into())])
            || planned.contains(&vec![("plain".into(), "past".into())])
    );
    for group in &plan.groups {
        assert_ne!(group.retires, inside[0].3);
        assert_ne!(group.retires, past[1].3);
    }
}

#[test]
fn hardlinks_count_once() {
    let fs = Btrfs::new();
    let data = random_bytes(8, 4 * BLOCK_USIZE);
    fs.write("a", &data);
    fs::hard_link(fs.path("a"), fs.path("a2")).unwrap();
    fs.write("b", &data);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.scan.stats.fingerprinted, 2);
    let classes = s.classes();
    assert_eq!(classes.len(), 1);
    let class: Vec<&str> = classes[0].iter().map(String::as_str).collect();
    assert!(class == ["a", "b"] || class == ["a2", "b"], "{class:?}");
    assert_eq!(s.plan().groups.len(), 1);
}

#[test]
fn reflinked_files_are_fingerprinted_once() {
    let fs = Btrfs::new();
    let data = random_bytes(9, 16 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.reflink("a", "b");
    fs.sync();
    // Both reference the same bytes: nothing to do, nothing read.
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), [] as [Vec<String>; 0]);
    assert_eq!(s.scan.stats.fingerprinted, 0);

    // An independent copy is retired onto the shared allocation.
    fs.write("c", &data);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["a", "b", "c"]]));
    assert_eq!(s.scan.stats.layout_shortcuts, 1);
    assert_eq!(
        s.listed(s.census("a", 0)),
        [(Some("a".into()), 0), (Some("b".into()), 0)]
    );
    let planned = s.planned();
    assert_eq!(planned.len(), 1);
    assert_eq!(planned[0][0].0, "c");
}

#[test]
fn census_lists_references_outside_the_scope() {
    let fs = Btrfs::new();
    fs.subvolume("snapped");
    fs.subvolume("alone");
    let snapped = random_bytes(10, 4 * BLOCK_USIZE);
    fs.write("snapped/a", &snapped);
    fs.write("snapped/b", &snapped);
    fs.snapshot("snapped", "snapshot", true);
    let alone = random_bytes(11, 4 * BLOCK_USIZE);
    fs.write("alone/a", &alone);
    fs.write("alone/b", &alone);
    fs.sync();

    let s = scan(&fs, &["snapped", "alone"]);
    // The snapshot (out of scope) also references the snapped copies, so
    // none of theirs can be retired: that is explained per allocation.
    assert_eq!(
        s.classes(),
        strings(&[&["alone/a", "alone/b"], &["snapped/a", "snapped/b"]])
    );
    let plan = s.plan();
    let mut explained: Vec<(String, plan::Obstacle)> = (plan.unretired.iter())
        .filter(|u| matches!(u.obstacle, plan::Obstacle::Census(_)))
        .map(|u| {
            let [file] = u.files[..] else { panic!("{u:?}") };
            (s.rel_of(s.scan.files[file.0]), u.obstacle)
        })
        .collect();
    explained.sort_by(|a, b| a.0.cmp(&b.0));
    let outside = plan::Obstacle::Census(plan::Shortfall::Outside);
    assert_eq!(
        explained,
        [("snapped/a".into(), outside), ("snapped/b".into(), outside)]
    );
    for name in ["alone/a", "alone/b"] {
        let census = s.listed(s.census(name, 0));
        assert_eq!(census, [(Some(name.to_string()), 0)]);
    }
    let planned = s.planned();
    assert_eq!(planned.len(), 1);
    assert!(planned[0][0].0.starts_with("alone/"));
}

#[test]
fn unprivileged_asserts_unshared_only_without_shared_or_unwritten() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    let data = random_bytes(12, 8 * BLOCK_USIZE);
    for name in ["u/a", "u/b", "u/c", "u/p"] {
        fs.write(name, &data);
    }
    fs.reflink("u/a", "u/r");
    fs.fallocate("u/p", 8 * BLOCK, 2 * BLOCK, true);
    for name in ["u/a", "u/b", "u/c", "u/p", "u/r"] {
        fs.chown(name, USER, USER);
    }
    fs.sync();

    let s = as_user(USER, USER, || scan(&fs, &["u"]));
    assert!(!s.scan.inventory.scope().mode().is_root());
    // Only b and c may be destinations.
    let classes = s.classes();
    assert_eq!(classes.len(), 1);
    let class = &classes[0];
    assert_eq!(class.len(), 5);
    // FIEMAP can't tell an address from its reuse: no layout shortcuts.
    assert_eq!(s.scan.stats.layout_shortcuts, 0);
    let model = &s.scan.model;
    for (i, alloc) in model.allocations.iter().enumerate() {
        let AllocIdentity::FileData { file } = s.scan.allocations[i] else {
            panic!("{:?}", s.scan.allocations[i])
        };
        let unshared = matches!(s.rel(file).as_str(), "u/b" | "u/c");
        let expected = if unshared {
            Census::AssertedUnshared
        } else {
            Census::Unknown
        };
        assert_eq!(alloc.census, expected, "{}", s.rel(file));
        assert_eq!(alloc.disk_bytes, None);
    }
    let mut retired: Vec<String> = (s.plan().groups.iter())
        .map(|g| match s.scan.allocations[g.retires.0] {
            AllocIdentity::FileData { file } => s.rel(file),
            other => panic!("{other:?}"),
        })
        .collect();
    retired.sort();
    assert_eq!(retired, ["u/b", "u/c"]);
    for group in s.planned() {
        let src = group[0].1.as_str();
        assert!(["u/a", "u/p", "u/r"].contains(&src), "{group:?}");
    }
}

#[test]
fn a_shrunk_file_matches_only_files_shrunk_alike() {
    let fs = Btrfs::new();
    let original = random_bytes(13, 2 * BLOCK_USIZE);
    let len = BLOCK_USIZE + 100;
    for name in ["truncated", "truncated2"] {
        fs.write(name, &original);
        fs.sync();
        let file = OpenOptions::new().write(true).open(fs.path(name)).unwrap();
        file.set_len(len as u64).unwrap();
    }
    fs.write("fresh", &original[..len]);
    fs.write("fresh2", &original[..len]);
    fs.sync();
    // The stored EOF csums differ (tests/vm/csum.rs shows why).
    let eof_csum = |name| {
        let file = fs.open(name);
        let mut ranges = get_csums(file.as_fd(), BLOCK, BLOCK).unwrap();
        let range = ranges.next().unwrap().unwrap();
        range.csums().next().unwrap().to_vec()
    };
    assert_ne!(eof_csum("truncated"), eof_csum("fresh"));

    let s = scan(&fs, &["."]);
    assert_eq!(
        s.classes(),
        strings(&[&["fresh", "fresh2"], &["truncated", "truncated2"]])
    );
    // The price of not reading the last block of every file.
    assert_eq!(s.scan.stats.fingerprint_bytes_read, 0);
    assert_eq!(s.plan().groups.len(), 2);
}

fn crc32c(data: &[u8]) -> u32 {
    let sum = compute(CsumType::Crc32c, data).unwrap();
    u32::from_le_bytes(sum.as_bytes().try_into().unwrap())
}

/// `block` with byte `at` changed and four bytes from `fix` chosen so its
/// crc32c is unchanged.
pub(crate) fn forge_crc32c(block: &[u8], at: usize, fix: usize) -> Vec<u8> {
    let mut out = block.to_vec();
    out[at] ^= 0x5a;
    with_crc32c(&out, fix, crc32c(block))
}

/// `data` with four bytes from `fix` chosen so its crc32c is `target`. CRC
/// is affine over GF(2), so 32 bits can produce any change.
fn with_crc32c(data: &[u8], fix: usize, target: u32) -> Vec<u8> {
    let crc = crc32c;
    let mut out = data.to_vec();
    let base = crc(&out);
    let flip = |data: &mut [u8], bit: usize| data[fix + bit / 8] ^= 1 << (bit % 8);
    // basis[b]: a combination of bit flips (mask) whose crc effect has
    // highest set bit b.
    let mut basis: [Option<(u32, u32)>; 32] = [None; 32];
    for bit in 0..32 {
        let mut flipped = out.clone();
        flip(&mut flipped, bit);
        let (mut effect, mut mask) = (crc(&flipped) ^ base, 1u32 << bit);
        while effect != 0 {
            let top = 31 - effect.leading_zeros() as usize;
            match basis[top] {
                Some((e, m)) => (effect, mask) = (effect ^ e, mask ^ m),
                None => {
                    basis[top] = Some((effect, mask));
                    break;
                }
            }
        }
    }
    let (mut want, mut mask) = (base ^ target, 0);
    while want != 0 {
        let top = 31 - want.leading_zeros() as usize;
        let (e, m) = basis[top].expect("32 consecutive bits span every crc change");
        (want, mask) = (want ^ e, mask ^ m);
    }
    for bit in (0..32).filter(|bit| mask & (1 << bit) != 0) {
        flip(&mut out, bit);
    }
    assert_eq!(crc(&out), target);
    out
}

/// Rewrites one byte of `path` with its own value, which changes nothing
/// but mtime and ctime.
fn touch(path: &[u8]) {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(OsStr::from_bytes(path))
        .unwrap();
    let mut byte = [0];
    file.read_exact_at(&mut byte, 0).unwrap();
    file.write_all_at(&byte, 0).unwrap();
}

/// A test hook: at `stage`, touches the file named `victim` and deletes the
/// one named `gone`.
fn hook_at(stage: Stage, at: Stage, tree: &Tree, place: Place) {
    let path = tree.path(place);
    if stage != at {
    } else if path.ends_with(b"/victim") {
        touch(&path);
    } else if path.ends_with(b"/gone") {
        fs::remove_file(OsStr::from_bytes(&path)).unwrap();
    }
}

pub fn with_hook(hook: fn(Stage, &Tree, Place)) -> Options {
    Options {
        hook: Some(hook),
        ..Options::default()
    }
}

#[test]
fn file_changed_while_fingerprinted_is_left_out() {
    let fs = Btrfs::new();
    let data = random_bytes(15, 4 * BLOCK_USIZE);
    fs.write("victim", &data);
    fs.write("twin", &data);
    fs.sync();
    let hook = |stage, tree: &_, place| hook_at(stage, Stage::Fingerprint, tree, place);
    let s = scan_with(&fs, &["."], with_hook(hook));
    assert_eq!(
        s.file_diagnostics(),
        [("victim".to_string(), Code::Changed)]
    );
    assert_eq!(s.scan.stats.fingerprinted, 1, "only twin");
    assert_eq!(s.classes(), [] as [Vec<String>; 0]);
    assert_eq!(s.plan().groups, []);
}

/// The survey reads many files' metadata at a time: each gets its own, among
/// inodes that take no part, in every subvolume.
#[test]
fn a_survey_of_many_files_finds_each_ones_own() {
    let fs = Btrfs::new();
    let dir = |i: u64| if i.is_multiple_of(3) { "nocow/" } else { "" };
    let mut expected = Vec::new();
    for vol in ["v1", "v2"] {
        fs.subvolume(vol);
        fs.mkdir(&format!("{vol}/nocow"));
        fs.chattr(&format!("{vol}/nocow"), "+C");
        for i in 0..300u64 {
            // Few sizes are shared by more than a pair; every third pair is one of
            // `NODATASUM` files, every seventh isn't equal.
            let len = (4 + i as usize % 5) * BLOCK_USIZE + i as usize % 250;
            let mut names = Vec::new();
            for copy in ["a", "b"] {
                let name = format!("{vol}/{}{i}{copy}", dir(i));
                let seed = i + u64::from(i % 7 == 0 && copy == "b") * 1000;
                let file = fs.write(&name, &random_bytes(seed, len));
                let flags = rustix::fs::XattrFlags::empty();
                rustix::fs::setxattr(&file, "user.x", &[7; 100], flags).unwrap();
                std::os::unix::fs::symlink("x", fs.path(&format!("{name}-link"))).unwrap();
                fs.write(&format!("{name}-inline"), b"x");
                names.push(name);
            }
            if i % 7 != 0 {
                expected.push(names);
            }
        }
    }
    fs.sync();
    let options = Options {
        policy: walk::Policy {
            include_nocow: true,
            ..walk::Policy::default()
        },
        ..Options::default()
    };
    let paths: Vec<PathBuf> = ["v1", "v2"].iter().map(|v| fs.path(v)).collect();
    let scope = Scope::resolve(&paths, &[] as &[PathBuf]).unwrap();
    let scan = scan::scan(scope, default_fd_budget(), options).unwrap();
    let s = Scanned {
        scan,
        mnt: fs.root().to_owned(),
    };
    expected.retain(|names| names[0].starts_with("v1/"));
    // The same sizes and data in both subvolumes: classes of four.
    for names in &mut expected {
        let others: Vec<_> = names.iter().map(|n| n.replace("v1/", "v2/")).collect();
        names.extend(others);
    }
    // Where the copies differ, each equals its counterpart.
    for i in (0..300).step_by(7) {
        for copy in ["a", "b"] {
            expected.push(
                ["v1", "v2"]
                    .map(|v| format!("{v}/{}{i}{copy}", dir(i)))
                    .to_vec(),
            );
        }
    }
    expected.sort();
    assert_eq!(s.classes(), expected);
    let nodatasum = |rel: &str| s.scan.model.files[s.file(rel).0].compat.nodatasum;
    assert!(nodatasum("v2/nocow/3a") && !nodatasum("v2/4a"));
}

#[test]
fn inline_files_take_no_role() {
    let fs = Btrfs::new();
    let data = random_bytes(16, 100);
    fs.write("x", &data);
    fs.write("y", &data);
    fs.sync();
    let s = scan_with(&fs, &["."], Options::default());
    assert_eq!(
        s.file_diagnostics(),
        [
            ("x".to_string(), Code::Inline),
            ("y".to_string(), Code::Inline)
        ]
    );
    assert_eq!(s.classes(), [] as [Vec<String>; 0]);
}

#[test]
fn source_only_files_join_classes_but_are_never_retired() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    let data = random_bytes(17, 4 * BLOCK_USIZE);
    fs.write("sv/a", &data);
    fs.snapshot("sv", "ro", true);
    fs.write("b", &data);
    fs.sync();
    let s = scan(&fs, &["."]);
    // sv/a and ro/a share their allocation (one fingerprint, identical
    // layout); b is an independent copy.
    assert_eq!(s.classes(), strings(&[&["b", "ro/a", "sv/a"]]));
    assert_eq!(s.scan.model.files[s.file("ro/a").0].role, Role::SourceOnly);
    // The snapshot's reference pins the shared allocation, so b goes.
    let planned = s.planned();
    assert_eq!(planned.len(), 1);
    let (dst, src) = &planned[0][0];
    assert!(
        dst == "b" && (src == "ro/a" || src == "sv/a"),
        "{planned:?}"
    );
}

#[test]
fn huge_sparse_files_cost_only_their_data() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    // A data block, nearly 2^63 bytes of hole (the most a file can span),
    // and a partial EOF block: hashing or reading the hole block by block
    // would never finish.
    let head = random_bytes(18, BLOCK_USIZE);
    let tail = random_bytes(19, 100);
    for name in ["u/a", "u/b"] {
        fs.write_at(name, 0, &head);
        fs.write_at(name, (1 << 63) - 2 * BLOCK, &tail);
        fs.chown(name, USER, USER);
    }
    fs.sync();
    for unprivileged in [false, true] {
        let s = if unprivileged {
            as_user(USER, USER, || scan(&fs, &["u"]))
        } else {
            scan(&fs, &["u"])
        };
        assert_eq!(s.classes(), strings(&[&["u/a", "u/b"]]));
        assert_eq!(s.scan.stats.fingerprint_bytes_read, 0);
        // Root mode retires one copy of each block; unprivileged mode, one
        // file onto the other.
        let groups = if unprivileged { 1 } else { 2 };
        assert_eq!(s.plan().groups.len(), groups, "{unprivileged}");
    }
}

#[test]
fn nodatasum_files_never_reuse_digests() {
    // NODATASUM data can be overwritten in place, so an identical layout
    // doesn't mean identical bytes over time.
    let fs = Btrfs::with(Config {
        mount_options: vec!["nodatasum"],
        ..Config::default()
    });
    let data = random_bytes(20, 4 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.reflink("a", "b");
    fs.write("c", &data);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["a", "b", "c"]]));
    assert_eq!(s.scan.stats.layout_shortcuts, 0);
    assert_eq!(s.scan.stats.fingerprint_bytes_read, 3 * data.len() as u64);
}

#[test]
fn bookends_are_two_references_to_one_allocation() {
    let fs = Btrfs::new();
    let data = random_bytes(21, 4 * BLOCK_USIZE);
    fs.write("f", &data);
    fs.sync();
    // Overwriting block 1 leaves [0, 1) and [2, 4) referencing the
    // original allocation, at alloc offsets 0 and 2 blocks.
    let middle = random_bytes(22, BLOCK_USIZE);
    fs.write_at("f", BLOCK, &middle);
    let mut copy = data.clone();
    copy[BLOCK_USIZE..2 * BLOCK_USIZE].copy_from_slice(&middle);
    fs.write("g", &copy);
    fs.sync();

    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["f", "g"]]));
    let model = &s.scan.model;
    let f = &model.files[s.file("f").0];
    let mut extents: Vec<_> = (f.extents.iter())
        .map(|e| {
            (
                e.offset / BLOCK,
                e.len / BLOCK,
                e.alloc,
                e.alloc_offset / BLOCK,
            )
        })
        .collect();
    extents.sort();
    let original = extents[0].2;
    assert_eq!(extents[0], (0, 1, original, 0));
    assert_eq!(extents[2], (2, 2, original, 2));
    assert_eq!(
        s.listed(s.census("f", 0)),
        [(Some("f".into()), 0), (Some("f".into()), 2 * BLOCK)]
    );
    // The bookended allocation serves 3 of its 4 blocks: least efficient,
    // retired first, and its reuse of "g" leaves "f"'s new block next.
    let plan = s.plan();
    assert!(plan.groups.iter().any(|g| g.retires == original));
    assert!(
        s.planned()
            .iter()
            .flatten()
            .all(|(dst, src)| (dst.as_str(), src.as_str()) == ("f", "g"))
    );
}

#[test]
fn compressed_bookends_reference_into_the_allocation() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["compress-force=zstd"],
        ..Config::default()
    });
    // One compressed extent of 32 blocks; overwriting block 10 leaves
    // references at alloc offsets 0 and 11 blocks of its decoded data.
    let data = compressible_bytes(32 * BLOCK_USIZE);
    fs.write("f", &data);
    fs.sync();
    let middle = random_bytes(23, BLOCK_USIZE);
    fs.write_at("f", 10 * BLOCK, &middle);
    let mut copy = data.clone();
    copy[10 * BLOCK_USIZE..11 * BLOCK_USIZE].copy_from_slice(&middle);
    fs.write("g", &copy);
    fs.sync();

    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["f", "g"]]));
    let f = &s.scan.model.files[s.file("f").0];
    let mut extents: Vec<_> = (f.extents.iter())
        .map(|e| {
            (
                e.offset / BLOCK,
                e.len / BLOCK,
                e.alloc,
                e.alloc_offset / BLOCK,
            )
        })
        .collect();
    extents.sort();
    let original = extents[0].2;
    assert_eq!(extents[0], (0, 10, original, 0));
    assert_eq!(extents[2], (11, 21, original, 11));
    let plan = s.plan();
    assert!(plan.groups.iter().any(|g| g.retires == original));
    for group in &plan.groups {
        for action in group.actions.iter().filter(|a| a.dst_alloc_offset != 0) {
            assert_eq!(action.dst_alloc_offset, action.dst_offset);
        }
    }
}

#[test]
fn census_sees_writes_the_scan_found_uncommitted() {
    // Nothing commits on its own during the test.
    let fs = Btrfs::with(Config {
        mount_options: vec!["commit=300"],
        ..Config::default()
    });
    let data = random_bytes(24, 4 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    let s = scan(&fs, &["."]);
    for name in ["a", "b"] {
        assert_eq!(s.listed(s.census(name, 0)), [(Some(name.to_string()), 0)]);
    }
    assert_eq!(s.plan().groups.len(), 1);
}

/// A file changed after the sync: if its items have the change when they are
/// read, it is as good as one changed before. If not, that is found out when
/// the file is read.
#[test]
fn a_file_changed_after_the_sync_is_seen_changed_or_left_out() {
    for synced in [true, false] {
        let fs = Btrfs::new();
        let data = random_bytes(26, 4 * BLOCK_USIZE);
        fs.write("victim", &data);
        fs.write("twin", &data);
        fs.sync();
        next_tick();
        let touched = |stage, tree: &_, place| hook_at(stage, Stage::Survey, tree, place);
        let touched_and_synced = |stage, tree: &Tree, place| {
            hook_at(stage, Stage::Survey, tree, place);
            if stage == Stage::Survey {
                rustix::fs::syncfs(tree.fs_fd()).unwrap();
            }
        };
        let hook = if synced { touched_and_synced } else { touched };
        let s = scan_with(&fs, &["."], with_hook(hook));
        if synced {
            assert_eq!(s.file_diagnostics(), []);
            assert_eq!(s.classes(), strings(&[&["twin", "victim"]]));
        } else {
            let left_out = [("victim".to_string(), Code::Changed)];
            assert_eq!(s.file_diagnostics(), left_out);
            assert_eq!(s.scan.stats.fingerprinted, 1, "only twin");
            assert_eq!(s.scan.model.files.len(), 0);
        }
    }
}

#[test]
fn unprivileged_changed_and_vanished_files_are_left_out() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    let data = random_bytes(27, 4 * BLOCK_USIZE);
    for name in ["u/victim", "u/gone", "u/twin", "u/triplet"] {
        fs.write(name, &data);
        fs.chown(name, USER, USER);
    }
    fs.sync();
    let hook = |stage, tree: &Tree, place| {
        if stage != Stage::Survey {
            return;
        }
        let path = tree.path(place);
        if path.ends_with(b"/victim") {
            // Change the size after admission, before reopen: no dependence
            // on how soon a same-byte write advances the timestamps.
            OpenOptions::new()
                .write(true)
                .open(OsStr::from_bytes(&path))
                .unwrap()
                .set_len(BLOCK)
                .unwrap();
        } else if path.ends_with(b"/gone") {
            fs::remove_file(OsStr::from_bytes(&path)).unwrap();
        }
    };
    let s = as_user(USER, USER, || scan_with(&fs, &["u"], with_hook(hook)));
    assert_eq!(
        s.file_diagnostics(),
        [
            ("u/gone".to_string(), Code::Vanished),
            ("u/victim".to_string(), Code::Changed)
        ]
    );
    assert_eq!(s.classes(), strings(&[&["u/triplet", "u/twin"]]));
}

#[test]
fn zero_stored_csums_are_read_again() {
    // A block whose crc32c is 0 looks like a missing csum.
    let fs = Btrfs::new();
    let mut data = random_bytes(28, 4 * BLOCK_USIZE);
    let zero = with_crc32c(&data[..BLOCK_USIZE], 200, 0);
    data[..BLOCK_USIZE].copy_from_slice(&zero);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let file = fs.open("a");
    let mut ranges = get_csums(file.as_fd(), 0, BLOCK).unwrap();
    let first = ranges
        .next()
        .unwrap()
        .unwrap()
        .csums()
        .next()
        .unwrap()
        .to_vec();
    assert_eq!(first, [0; 4]);
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["a", "b"]]));
    assert_eq!(s.scan.stats.fingerprint_bytes_read, 2 * BLOCK);
}

#[test]
fn relocation_gives_allocations_new_identities() {
    // Compressed, so that the digests take reading, and are learned.
    let fs = Btrfs::with(Config {
        mount_options: vec!["compress-force=zstd"],
        ..Config::default()
    });
    let data = compressible_bytes(4 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let identities = |s: &Scanned| {
        let mut ids: Vec<_> = s.scan.allocations.clone();
        ids.sort_by_key(|a| format!("{a:?}"));
        ids
    };
    let scan = || {
        let scope = Scope::resolve(&[fs.root()], &[] as &[PathBuf]).unwrap();
        let (options, cached) = (Options::default(), scan::Cached::default());
        let fds = default_fd_budget();
        let scan = scan::scan_with(scope, fds, options, Some(&cached), &mut Passes::default());
        Scanned {
            scan: scan.unwrap(),
            mnt: fs.root().to_owned(),
        }
    };
    let before = scan();
    crate::fixture::run(
        "btrfs",
        &["balance", "start", "-d", fs.root().to_str().unwrap()],
    );
    fs.sync();
    let after = scan();
    let digests = |s: &Scanned| -> Vec<_> {
        let learned = s.scan.learned.fingerprints.iter();
        learned.map(|f| f.fingerprint.digest).collect()
    };
    assert_eq!(digests(&before).len(), 2);
    assert_eq!(digests(&before), digests(&after));
    let (old, new) = (identities(&before), identities(&after));
    assert_eq!(new.len(), 2);
    assert!(old.iter().all(|a| !new.contains(a)), "{old:?} {new:?}");
    for name in ["a", "b"] {
        assert_eq!(
            after.listed(after.census(name, 0)),
            [(Some(name.to_string()), 0)]
        );
    }
    assert_eq!(after.plan().groups.len(), 1);
}

/// A test hook: before `victim` is surveyed, writes a copy of it to
/// `fresh` and dedupes `victim` onto that: its content and marker stay,
/// but its data now lives in an allocation the extent tree doesn't have yet.
fn move_victim_to_fresh(stage: Stage, tree: &Tree, place: Place) {
    let path = tree.path(place);
    if stage != Stage::Survey || !path.ends_with(b"/victim") {
        return;
    }
    let victim = fs::File::open(OsStr::from_bytes(&path)).unwrap();
    let data = fs::read(OsStr::from_bytes(&path)).unwrap();
    let fresh_path = [&path[..path.len() - b"victim".len()], b"fresh"].concat();
    fs::write(OsStr::from_bytes(&fresh_path), &data).unwrap();
    let fresh = fs::File::open(OsStr::from_bytes(&fresh_path)).unwrap();
    let dest = DedupeDest {
        fd: victim.as_fd(),
        offset: 0,
    };
    let len = data.len() as u64;
    assert_eq!(
        dedupe_range(fresh.as_fd(), 0, len, &[dest]).unwrap(),
        [DedupeStatus::Same]
    );
}

#[test]
fn census_gaps_are_reported() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["commit=300"],
        ..Config::default()
    });
    let data = random_bytes(30, 4 * BLOCK_USIZE);
    fs.write("victim", &data);
    fs.write("twin", &data);
    // A read-only snapshot's copy: its allocation can't be retired.
    fs.subvolume("sv");
    fs.write("sv/c", &data);
    fs.snapshot("sv", "ro", true);
    fs.sync();
    let s = scan_with(&fs, &["."], with_hook(move_victim_to_fresh));
    assert_eq!(s.classes(), strings(&[&["ro/c", "sv/c", "twin", "victim"]]));
    let victim_alloc = s.scan.model.files[s.file("victim").0].extents[0].alloc;
    assert_eq!(
        s.scan.diagnostics,
        [Diagnostic::Census {
            alloc: s.scan.allocations[victim_alloc.0],
            gap: CensusGap::Delayed
        }]
    );
    assert_eq!(
        s.scan.model.allocations[victim_alloc.0].census,
        Census::Unknown
    );
    assert_eq!(s.scan.stats.census_not_taken, 1);
}

/// The filesystem's data space, all taken but for what is freed from now on.
fn fill(fs: &Btrfs) {
    let filler = fs::File::create(fs.path("filler")).unwrap();
    let (mut at, mut len) = (0, 1 << 30);
    while len >= BLOCK {
        let flags = rustix::fs::FallocateFlags::empty();
        match rustix::fs::fallocate(&filler, flags, at, len) {
            Ok(()) => at += len,
            Err(e) => {
                assert_eq!(e, rustix::io::Errno::NOSPC);
                len /= 2;
            }
        }
    }
    fs.sync();
}

fn physical(path: &Path) -> Vec<u64> {
    let file = fs::File::open(path).unwrap();
    let extents = clarified::sys::fiemap(file.as_fd(), 0, u64::MAX).unwrap();
    extents.iter().map(|e| e.physical).collect()
}

fn dedupe(from: &Path, onto: &Path) {
    let (from, onto) = (fs::File::open(from).unwrap(), fs::File::open(onto).unwrap());
    let len = from.metadata().unwrap().len();
    let dest = DedupeDest {
        fd: from.as_fd(),
        offset: 0,
    };
    let done = dedupe_range(onto.as_fd(), 0, len, &[dest]).unwrap();
    assert_eq!(done, [DedupeStatus::Same]);
}

/// Frees the allocation of `victim` in the same directory, with content and
/// marker as they were, and has the other data of `late` allocated in its
/// place, the only one there is: one key, two allocations.
fn reuse_address(dir: &Path) {
    let sync = || rustix::fs::syncfs(fs::File::open(dir).unwrap()).unwrap();
    let (victim, late) = (dir.join("victim"), dir.join("late"));
    let marker = |path| {
        let stat = statx(fs::File::open(path).unwrap().as_fd()).unwrap();
        (stat.size, stat.mtime, stat.ctime)
    };
    let before = (physical(&victim), marker(&victim), marker(&late));
    dedupe(&victim, &dir.join("twin"));
    sync();
    let data = fs::read(&late).unwrap();
    let reuse = dir.with_file_name("reuse");
    fs::write(&reuse, &data).unwrap();
    sync();
    assert_eq!(physical(&reuse), before.0, "the only space there is");
    dedupe(&late, &reuse);
    sync();
    assert_eq!(physical(&late), before.0);
    assert_eq!((marker(&victim), marker(&late)), (before.1, before.2));
}

/// An address freed and allocated again while layouts are read, or once they
/// all are, before the extent tree is asked: files that saw different
/// allocations there aren't taken to share data, or the new one for the old.
#[test]
fn reused_addresses_are_not_taken_for_one_allocation() {
    fn parent(tree: &Tree, place: Place) -> PathBuf {
        let path = tree.path(place);
        Path::new(OsStr::from_bytes(&path))
            .parent()
            .unwrap()
            .to_owned()
    }
    // "victim" was read by then: files are, in the order of their inodes.
    let hooks: [(bool, scan::Hook); 2] = [
        (true, |stage, tree, place| {
            if stage == Stage::Layout && path_ends(tree, place, b"/late") {
                reuse_address(&parent(tree, place));
            }
        }),
        (false, |stage, tree, place| {
            if stage == Stage::Identify {
                reuse_address(&parent(tree, place));
            }
        }),
    ];
    for (late_sees_it, hook) in hooks {
        let fs = Btrfs::with(Config {
            image_bytes: 256 << 20,
            ..Config::default()
        });
        fs.mkdir("t");
        let (data, other) = (
            random_bytes(32, 4 * BLOCK_USIZE),
            random_bytes(33, 4 * BLOCK_USIZE),
        );
        for (name, data) in [
            ("t/victim", &data),
            ("t/twin", &data),
            ("t/late", &other),
            ("t/later", &other),
        ] {
            fs.write(name, data);
            fs.sync();
        }
        fill(&fs);
        next_tick();
        let s = scan_with(&fs, &["t"], with_hook(hook));
        assert_eq!(
            s.classes(),
            strings(&[&["t/late", "t/later"], &["t/twin", "t/victim"]])
        );
        let extent = |rel| &s.scan.model.files[s.file(rel).0].extents[0];
        let victim = s.scan.allocations[extent("t/victim").alloc.0];
        let AllocIdentity::Extent { disk_bytenr, .. } = victim else {
            panic!("{victim:?}")
        };
        assert_eq!(physical(&fs.path("t/late")), [disk_bytenr]);
        let reallocated = Diagnostic::Census {
            alloc: AllocIdentity::Extent {
                disk_bytenr,
                disk_num_bytes: 4 * BLOCK,
                generation: None,
            },
            gap: CensusGap::Reallocated,
        };
        assert!(
            s.scan.diagnostics.contains(&reallocated),
            "{:?}",
            s.scan.diagnostics
        );
        assert_eq!(s.census("t/victim", 0), &Census::Unknown);
        let late = s.scan.allocations[extent("t/late").alloc.0];
        assert_ne!(extent("t/late").alloc, extent("t/victim").alloc);
        assert_eq!(late == victim, late_sees_it, "{late:?}");
        // Neither is a destination: what its space is, isn't known.
        for group in s.planned() {
            assert!(group.iter().all(|(dst, _)| dst != "t/victim"));
            assert!(!late_sees_it || group.iter().all(|(dst, _)| dst != "t/late"));
        }
    }
}

/// How far each phase that goes over allocations got.
#[derive(Default)]
struct Tallies(Vec<(scan::Phase, scan::Tally)>);
impl scan::Observer for Tallies {
    fn progress(&mut self, phase: scan::Phase, stats: &scan::Stats) {
        let Some(tally) = stats.allocations else {
            return;
        };
        assert_eq!(stats.pass, None);
        match self.0.last_mut() {
            Some(last) if last.0 == phase => {
                assert!(tally.done >= last.1.done && tally.total == last.1.total);
                last.1 = tally;
            }
            _ => self.0.push((phase, tally)),
        }
    }
}

/// Many allocations at once, by several threads, whatever their references
/// are: each gets its own.
#[test]
fn every_allocation_gets_its_own_census() {
    const EACH: usize = 40;
    let fs = Btrfs::with(Config {
        mount_options: vec!["commit=300"],
        ..Config::default()
    });
    fs.mkdir("t");
    fs.mkdir("outside");
    let len = 8 * BLOCK_USIZE;
    for i in 0..EACH {
        for (kind, name) in ["alone", "outside", "shared", "twice", "moved"]
            .iter()
            .enumerate()
        {
            let data = random_bytes((40_000 + 10 * i + kind) as u64, len);
            for copy in ["a", "b"] {
                fs.write(&format!("t/{copy}-{name}-{i}"), &data);
            }
        }
        fs.reflink(&format!("t/a-outside-{i}"), &format!("outside/{i}"));
        fs.reflink(&format!("t/a-shared-{i}"), &format!("t/c-shared-{i}"));
    }
    fs.sync();
    for i in 0..EACH {
        // The first allocation keeps references on both sides.
        let block = random_bytes(50_000 + i as u64, BLOCK_USIZE);
        for copy in ["a", "b"] {
            fs.write_at(&format!("t/{copy}-twice-{i}"), 3 * BLOCK, &block);
        }
    }
    fs.sync();
    next_tick();
    let hook: scan::Hook = |stage, tree, place| {
        if stage != Stage::Identify {
            return;
        }
        let path = tree.path(place);
        let dir = Path::new(OsStr::from_bytes(&path)).parent().unwrap();
        for i in 0..EACH {
            if i == EACH / 2 {
                // So the extent tree is rid of those until here.
                rustix::fs::syncfs(tree.fs_fd()).unwrap();
            }
            let moved = dir.join(format!("a-moved-{i}"));
            let fresh = dir.with_file_name(format!("fresh-{i}"));
            fs::write(&fresh, fs::read(&moved).unwrap()).unwrap();
            dedupe(&moved, &fresh);
        }
    };
    let scope = Scope::resolve(&[fs.path("t")], &[] as &[PathBuf]).unwrap();
    let mut tallies = Tallies::default();
    let fds = default_fd_budget();
    let scan = scan::scan_with(scope, fds, with_hook(hook), None, &mut tallies).unwrap();
    let s = Scanned {
        scan,
        mnt: fs.root().to_owned(),
    };
    let file = |name: String, offset| (Some(name), offset);
    for i in 0..EACH {
        for copy in ["a", "b"] {
            let of = |name: &str| s.census(&format!("t/{copy}-{name}-{i}"), 0);
            let itself = |name: &str| format!("t/{copy}-{name}-{i}");
            assert_eq!(s.listed(of("alone")), [file(itself("alone"), 0)]);
            assert_eq!(
                s.listed(of("twice")),
                [file(itself("twice"), 0), file(itself("twice"), 4 * BLOCK)]
            );
            if copy == "b" {
                for name in ["outside", "shared", "moved"] {
                    assert_eq!(s.listed(of(name)), [file(itself(name), 0)]);
                }
                continue;
            }
            assert_eq!(s.listed(of("outside")), [(None, 0)]);
            assert_eq!(
                s.listed(of("shared")),
                [
                    file(itself("shared"), 0),
                    file(format!("t/c-shared-{i}"), 0)
                ]
            );
            if i < EACH / 2 {
                assert_eq!(of("moved"), &Census::Unknown);
            } else {
                // The extent tree may still have it: with no reference, which
                // isn't what the model has.
                let none = Census::Listed(Vec::new());
                assert!([&Census::Unknown, &none].contains(&of("moved")));
            }
        }
    }
    let gaps: Vec<_> = (s.scan.diagnostics.iter())
        .map(|d| match d {
            Diagnostic::Census { gap, .. } => *gap,
            d => panic!("{d:?}"),
        })
        .collect();
    assert!(gaps.len() >= EACH / 2 && gaps.len() <= EACH);
    assert!(gaps.iter().all(|gap| *gap == CensusGap::Delayed));
    let moved = |file: &str| file.starts_with("t/a-moved-");
    assert!(s.planned().iter().flatten().all(|(dst, _)| !moved(dst)));
    // Two for each pair, and what "twice" was overwritten with.
    let all = 12 * EACH as u64;
    let phases: Vec<_> = tallies
        .0
        .iter()
        .map(|&(p, t)| (p, t.done, t.total))
        .collect();
    let (identify, census) = (scan::Phase::Identify, scan::Phase::Census);
    assert_eq!(phases, [(identify, all, all), (census, all, all)]);
}

/// An allocation with more references than the kernel lists has no census, and
/// others do.
#[test]
fn too_many_references_are_no_census() {
    /// 16 MiB hold fewer references.
    const CLONES: usize = 5120;
    const SNAPSHOTS: usize = 150;
    let fs = Btrfs::with(Config {
        mount_options: vec!["max_inline=0"],
        ..Config::default()
    });
    fs.subvolume("sv");
    let block = random_bytes(60, BLOCK_USIZE);
    for name in ["sv/x", "y"] {
        fs.write(name, &block);
        fs.sync();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(fs.path(name))
            .unwrap();
        let mut blocks = 1;
        while blocks < CLONES {
            // btrfs clones what it can.
            let more = blocks.min(CLONES - blocks);
            let (mut from, mut to) = (0, blocks as u64 * BLOCK);
            let len = more * BLOCK_USIZE;
            let done =
                rustix::fs::copy_file_range(&file, Some(&mut from), &file, Some(&mut to), len);
            assert_eq!(done, Ok(len));
            blocks += more;
        }
    }
    for i in 0..SNAPSHOTS {
        fs.snapshot("sv", &format!("snap{i}"), true);
    }
    fs.sync();
    let s = scan_with(&fs, &["sv/x", "y"], Options::default());
    assert_eq!(s.classes(), strings(&[&["sv/x", "y"]]));
    let x = s.scan.model.files[s.file("sv/x").0].extents[0].alloc;
    assert_eq!(
        s.scan.diagnostics,
        [Diagnostic::Census {
            alloc: s.scan.allocations[x.0],
            gap: CensusGap::Truncated
        }]
    );
    assert_eq!(s.census("sv/x", 0), &Census::Unknown);
    let y = s.listed(s.census("y", 0));
    assert_eq!(y.len(), CLONES);
    assert_eq!(y[1], (Some("y".to_owned()), BLOCK));
}

/// Cancelled once it gets to a phase.
struct CancelIn(scan::Phase, bool);
impl scan::Observer for CancelIn {
    fn progress(&mut self, phase: scan::Phase, _stats: &scan::Stats) {
        self.1 |= phase == self.0;
    }

    fn cancelled(&mut self) -> bool {
        self.1
    }
}

/// Cancelled in a late phase, a scan has no model, as it would be a partial
/// view, and keeps what it learned.
#[test]
fn a_scan_cancelled_late_keeps_what_it_learned() {
    // Compressed, so that the digests take reading.
    let fs = Btrfs::with(Config {
        mount_options: vec!["compress-force=zstd"],
        ..Config::default()
    });
    const PAIRS: usize = 300;
    for i in 0..PAIRS {
        let mut data = compressible_bytes(2 * BLOCK_USIZE);
        data[..8].copy_from_slice(&i.to_le_bytes());
        for copy in ["a", "b"] {
            fs.write(&format!("{copy}{i}"), &data);
        }
    }
    fs.sync();
    use scan::Phase::{Census, Identify, Layout};
    for phase in [Layout, Identify, Census] {
        let scope = Scope::resolve(&[fs.root()], &[] as &[PathBuf]).unwrap();
        let cached = scan::Cached::default();
        let mut observer = CancelIn(phase, false);
        let scan = scan::scan_with(
            scope,
            default_fd_budget(),
            Options::default(),
            Some(&cached),
            &mut observer,
        )
        .unwrap();
        assert!(observer.1 && scan.cancelled, "{phase:?}");
        assert_eq!(scan.model.files.len(), 0);
        assert_eq!((scan.model.equal.len(), scan.allocations.len()), (0, 0));
        assert_eq!(scan.diagnostics, []);
        assert_eq!(scan.learned.fingerprints.len(), 2 * PAIRS);
    }
}

#[test]
fn files_amplified_by_reflinks_are_skipped() {
    let fs = Btrfs::new();
    // One 512 KiB allocation referenced 300 times: 150 MiB to read for
    // 512 KiB on disk, past the bound of 64 times the disk bytes plus 64 MiB.
    let chunk = random_bytes(31, 128 * BLOCK_USIZE);
    let chunks = 300u64;
    let len = chunk.len() as u64;
    fs.write("x", &chunk);
    fs.sync();
    for i in 1..chunks {
        fs.write_at("x", i * len, &chunk);
    }
    let x = fs.open("x");
    for i in 1..chunks {
        let dest = DedupeDest {
            fd: x.as_fd(),
            offset: i * len,
        };
        let status = dedupe_range(x.as_fd(), 0, len, &[dest]).unwrap();
        assert_eq!(status, [DedupeStatus::Same]);
    }
    drop(x);
    // A same-sized file, so "x" is a candidate.
    fs.write("y", b"");
    OpenOptions::new()
        .write(true)
        .open(fs.path("y"))
        .unwrap()
        .set_len(chunks * len)
        .unwrap();
    fs.sync();
    let s = scan_with(&fs, &["."], Options::default());
    assert_eq!(s.file_diagnostics(), [("x".to_string(), Code::Amplified)]);
    assert_eq!(s.scan.stats.fingerprinted, 0);
}

/// Extent-level matching with every block indexed.
pub fn with_extents(hook: Option<fn(Stage, &Tree, Place)>) -> Options {
    Options {
        extent: Some(scan::ExtentOptions {
            min_size: 128 << 10,
            max_entries: 1 << 20,
        }),
        hook,
        ..Options::default()
    }
}

/// Partial matching brackets each file's stream with its content marker: a
/// file written to while its block hashes were streamed, or deleted before,
/// is left out with a diagnostic, and only its own matches go.
#[test]
fn files_changed_or_gone_during_partial_matching_are_left_out() {
    let fs = Btrfs::new();
    let common = random_bytes(940, 2 << 20);
    let piece = |seed| random_bytes(seed, 1 << 20);
    for (name, seed) in [
        ("victim", 941),
        ("twin", 942),
        ("third", 943),
        ("gone", 944),
    ] {
        let mut file = fs::File::create(fs.path(name)).unwrap();
        let mut data = piece(seed);
        data.truncate((seed as usize - 940) * BLOCK_USIZE * 8);
        for part in [&data, &common] {
            std::io::Write::write_all(&mut file, part).unwrap();
            file.sync_all().unwrap();
        }
    }
    fs.sync();
    let hook = |stage, tree: &Tree, place| {
        if path_ends(tree, place, b"/gone") {
            hook_at(stage, Stage::Survey, tree, place);
            if stage == Stage::Survey {
                // Its items are gone, too.
                rustix::fs::syncfs(tree.fs_fd()).unwrap();
            }
        } else {
            hook_at(stage, Stage::Fingerprint, tree, place);
        }
    };
    let s = scan_with(&fs, &["."], with_extents(Some(hook)));
    assert_eq!(
        s.file_diagnostics(),
        [
            ("gone".to_string(), Code::Vanished),
            ("victim".to_string(), Code::Changed)
        ]
    );
    let sampling = s.scan.sampling.as_ref().unwrap();
    assert_eq!(sampling.files, 2, "only what could be read");
    // twin and third still match each other; victim takes no part.
    let mut members: Vec<String> = (s.scan.model.equal.iter())
        .flat_map(|run| run.members.iter().map(|m| s.rel(m.file)))
        .collect();
    members.sort();
    members.dedup();
    assert_eq!(members, ["third", "twin"]);
    assert_eq!(s.plan().groups.len(), 1);
}

pub fn path_ends(tree: &Tree, place: Place, suffix: &[u8]) -> bool {
    tree.path(place).ends_with(suffix)
}

/// A file that changes once its classes are established, whole-file and
/// partial ones, takes no part in any: the plan never rests on equality known
/// to be stale.
#[test]
fn a_file_changed_after_matching_leaves_its_classes() {
    let fs = Btrfs::with(Config {
        csum: "sha256",
        ..Config::default()
    });
    let data = random_bytes(960, 1 << 20);
    let longer = [&data[..], &random_bytes(961, 1 << 20)].concat();
    fs.write("victim", &data);
    fs.write("twin", &data);
    fs.write("longer", &longer);
    fs.sync();
    let hook = |stage, tree: &_, place| hook_at(stage, Stage::Layout, tree, place);
    for change in [false, true] {
        let s = scan_with(&fs, &["."], with_extents(change.then_some(hook)));
        let runs = s.scan.model.equal.iter();
        let members = runs.map(|run| {
            let mut names: Vec<_> = run.members.iter().map(|m| s.rel(m.file)).collect();
            names.sort();
            names
        });
        let members: Vec<_> = members.collect();
        if change {
            let left_out = [("victim".to_string(), Code::Changed)];
            assert_eq!(s.file_diagnostics(), left_out);
            assert_eq!(members, strings(&[&["longer", "twin"]]));
        } else {
            let all = [&["twin", "victim"][..], &["longer", "twin", "victim"]];
            assert_eq!(members, strings(&all));
        }
        assert!(!s.plan().groups.is_empty());
    }
}

/// One copy with many reflinks (one group of identical copies) and many
/// files holding the same range among other data: one run of all the copies.
#[test]
fn many_copies_of_one_range_keep_the_model_linear() {
    let fs = Btrfs::new();
    let range = random_bytes(996, 128 << 10);
    fs.write("hub", &range);
    for i in 0..32 {
        fs.reflink("hub", &format!("hub{i}"));
    }
    for (files, seed) in [(8, 997), (64, 998)] {
        for i in 0..files {
            let mut data = range.clone();
            data.extend(random_bytes(seed * 1000 + i, 64 << 10));
            fs.write(&format!("f{seed}-{i}"), &data);
        }
    }
    fs.sync();
    let s = scan_with(&fs, &["."], with_extents(None));
    let members: usize = s.scan.model.equal.iter().map(|r| r.members.len()).sum();
    assert_eq!((s.scan.model.equal.len(), members), (1, 105));
    // The reflinked copies' allocation is retired onto one of the others.
    let mut reflinks: Vec<String> = (0..32).map(|i| format!("hub{i}")).collect();
    reflinks.push("hub".into());
    reflinks.sort();
    let planned = s.planned();
    let retires_reflinks = |g: &Vec<(String, String)>| {
        let mut dsts: Vec<String> = g.iter().map(|(d, _)| d.clone()).collect();
        dsts.sort();
        dsts == reflinks && g.iter().all(|(_, src)| src.starts_with('f'))
    };
    assert!(planned.iter().any(retires_reflinks), "{planned:?}");
}

/// The passes made, each as far as it got.
#[derive(Default)]
struct Passes(Vec<(scan::Phase, scan::Pass)>);
impl scan::Observer for Passes {
    fn progress(&mut self, phase: scan::Phase, stats: &scan::Stats) {
        let Some(pass) = stats.pass else { return };
        match self.0.last_mut() {
            // Another pass of the same phase starts over, once one is done.
            Some(last) if last.0 == phase && last.1.files != last.1.files_total => {
                assert!(pass.files >= last.1.files && pass.bytes >= last.1.bytes);
                assert_eq!(pass.files_total, last.1.files_total);
                last.1 = pass;
            }
            _ => self.0.push((phase, pass)),
        }
    }
}

/// Progress ends at its total in every pass, whatever comes of the files:
/// unique, equal, shared already, left out, too short or too long to match
/// partially, or only partly equal. (Comparing has none: how much there will
/// be isn't known.)
#[test]
fn every_pass_ends_at_its_total() {
    let fs = Btrfs::new();
    let long = random_bytes(1300, 64 * BLOCK_USIZE);
    let mut longer = random_bytes(1301, BLOCK_USIZE);
    longer.extend(&long);
    for (name, data) in [
        ("long1", &long[..]),
        ("long2", &long),
        ("shifted", &longer),
        ("alone", &long[..40 * BLOCK_USIZE]),
        ("short1", &long[..4 * BLOCK_USIZE]),
        ("short2", &long[..4 * BLOCK_USIZE]),
        ("different", &longer[..4 * BLOCK_USIZE]),
        ("changes", &long[..5 * BLOCK_USIZE]),
        ("stays", &long[..5 * BLOCK_USIZE]),
        ("inline1", b"x"),
        ("inline2", b"y"),
    ] {
        fs.write(name, data);
    }
    fs.reflink("long1", "shared");
    next_tick();
    let hook = |stage, tree: &Tree, place| {
        if stage == Stage::Survey && tree.path(place).ends_with(b"/changes") {
            let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
            fs::write(path, b"changed").unwrap();
        }
        // In its item, but newer than the scan trusts: it takes opening.
        if stage == Stage::Survey && tree.path(place).ends_with(b"/long2") {
            let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
            fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
            rustix::fs::syncfs(tree.fs_fd()).unwrap();
        }
    };
    let options = with_extents(Some(hook));
    let scope = Scope::resolve(&[fs.root()], &[] as &[PathBuf]).unwrap();
    let mut passes = Passes::default();
    let cached = scan::Cached::default();
    scan::scan_with(
        scope,
        default_fd_budget(),
        options,
        Some(&cached),
        &mut passes,
    )
    .unwrap();
    let phases: Vec<scan::Phase> = passes.0.iter().map(|p| p.0).collect();
    use scan::Phase::{Fingerprint, Layout, Survey};
    assert_eq!(phases, [Survey, Survey, Fingerprint, Layout]);
    let files: Vec<u64> = passes.0.iter().map(|p| p.1.files).collect();
    assert_eq!(files[..2], [12, 1]);
    assert!(files[2] >= 3, "{files:?}");
    // Those equal to another, or in part.
    assert_eq!(files[3], 7);
    for (phase, pass) in passes.0 {
        assert_eq!(
            (pass.files, pass.bytes),
            (pass.files_total, pass.bytes_total),
            "{phase:?}"
        );
    }
}

/// The file that partial matching sampled for several equal ones changes before
/// the lookups: another stands in for it, whether it was found equal by its
/// extents or by its digest.
#[test]
fn equal_files_stand_in_for_one_that_changes() {
    for reflink in [true, false] {
        let fs = Btrfs::new();
        let data = random_bytes(960, 1 << 20);
        fs.write("victim", &data);
        if reflink {
            fs.reflink("victim", "twin");
        } else {
            fs.write("twin", &data);
        }
        let longer = [&data[..], &random_bytes(961, 1 << 20)].concat();
        fs.write("zlonger", &longer);
        fs.sync();
        // Read last, as the newest inode.
        let hook = |stage, tree: &Tree, place| {
            if stage == Stage::Fingerprint && path_ends(tree, place, b"/zlonger") {
                let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
                touch(path.with_file_name("victim").as_os_str().as_bytes());
            }
        };
        let s = scan_with(&fs, &["."], with_extents(Some(hook)));
        assert_eq!(
            s.file_diagnostics(),
            [("victim".to_string(), Code::Changed)]
        );
        let members = |run: &plan::EqualRun| {
            let mut names: Vec<_> = run.members.iter().map(|m| s.rel(m.file)).collect();
            names.sort();
            names
        };
        let runs: Vec<_> = s.scan.model.equal.iter().map(members).collect();
        assert_eq!(runs, strings(&[&["twin", "zlonger"]]), "{reflink}");
    }
}

/// Memory whose second half can't be read until [`StalledBuffer::release`]
/// makes it zeros: a write(2) from it stops there.
#[derive(Clone, Copy)]
struct StalledBuffer {
    uffd: i32,
    address: usize,
    half: usize,
}

impl StalledBuffer {
    fn new(first_half: &[u8]) -> StalledBuffer {
        // linux/userfaultfd.h: UFFD_API, and the ioctls UFFDIO_API and
        // UFFDIO_REGISTER (for missing pages).
        const API: u64 = 0xAA;
        const UFFDIO_API: libc::c_ulong = 0xc018_aa3f;
        const UFFDIO_REGISTER: libc::c_ulong = 0xc020_aa00;
        const MODE_MISSING: u64 = 1;
        let half = first_half.len();
        // SAFETY: a new private mapping, written within its bounds; the ioctls
        // get the structs that they take.
        unsafe {
            let uffd = libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC) as i32;
            assert!(uffd >= 0, "{}", std::io::Error::last_os_error());
            let mut api = [API, 0, 0];
            assert_eq!(libc::ioctl(uffd, UFFDIO_API, api.as_mut_ptr()), 0);
            let (rw, private) = (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            );
            let memory = libc::mmap(std::ptr::null_mut(), 2 * half, rw, private, -1, 0);
            assert_ne!(memory, libc::MAP_FAILED);
            std::ptr::copy_nonoverlapping(first_half.as_ptr(), memory.cast(), half);
            let address = memory as usize;
            let mut register = [(address + half) as u64, half as u64, MODE_MISSING, 0];
            assert_eq!(libc::ioctl(uffd, UFFDIO_REGISTER, register.as_mut_ptr()), 0);
            StalledBuffer {
                uffd,
                address,
                half,
            }
        }
    }

    fn release(self) {
        const UFFDIO_ZEROPAGE: libc::c_ulong = 0xc020_aa04;
        let mut range = [(self.address + self.half) as u64, self.half as u64, 0, 0];
        // SAFETY: the range registered in `new`, which is never unmapped.
        let done = unsafe { libc::ioctl(self.uffd, UFFDIO_ZEROPAGE, range.as_mut_ptr()) };
        assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
    }

    /// Writes all of it to the start of `file`.
    fn write_to(self, file: &fs::File) {
        let len = 2 * self.half;
        // SAFETY: as mapped in `new`.
        let written = unsafe { libc::pwrite(file.as_raw_fd(), self.address as *const _, len, 0) };
        assert_eq!(written, len as isize);
    }
}

/// One write(2) goes on from before the walk until after the survey, its first
/// half on disk: the survey finds the file equal to a snapshot taken meanwhile,
/// and it no longer is once it is read, or its layout is.
#[test]
fn a_write_under_way_makes_no_file_equal_to_its_snapshot() {
    static SURVEYED: AtomicBool = AtomicBool::new(false);
    const HALF: usize = 4 << 20;
    let old = random_bytes(4242, 2 * HALF);
    let new = random_bytes(4243, HALF);
    let snapshotted = [&new[..], &old[HALF..]].concat();
    let written = [&new[..], &[0; HALF]].concat();
    // The first PATH's file is the one read for both.
    let cases = [
        (["vol", "snap"], &written, strings(&[])),
        (
            ["snap", "vol"],
            &snapshotted,
            strings(&[&["other", "snap/f"]]),
        ),
    ];
    for (order, other, classes) in cases {
        let fs = Btrfs::new();
        fs.write("other", other);
        fs.subvolume("vol");
        fs.write("vol/f", &old);
        fs.sync();
        let buffer = StalledBuffer::new(&new);
        SURVEYED.store(false, Ordering::SeqCst);
        // `other` is read first, by its inode, and that is after the survey.
        let hook = |stage, tree: &Tree, place| {
            if stage == Stage::Fingerprint && path_ends(tree, place, b"/other") {
                SURVEYED.store(true, Ordering::SeqCst);
            }
        };
        let s = std::thread::scope(|scope| {
            let file = OpenOptions::new()
                .write(true)
                .open(fs.path("vol/f"))
                .unwrap();
            let writer = scope.spawn(move || buffer.write_to(&file));
            let half_written = || {
                fs.sync();
                fs::read(fs.path("vol/f")).unwrap() == snapshotted
            };
            let started = Instant::now();
            while !half_written() {
                assert!(started.elapsed() < Duration::from_secs(20), "no write");
                std::thread::sleep(Duration::from_millis(10));
            }
            fs.snapshot("vol", "snap", true);
            assert!(!writer.is_finished());
            // Also if the scan doesn't get there, so that the test ends.
            scope.spawn(move || {
                while !SURVEYED.load(Ordering::SeqCst) && started.elapsed().as_secs() < 40 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                buffer.release();
            });
            scan_with(&fs, &[order[0], order[1], "other"], with_hook(hook))
        });
        assert!(SURVEYED.load(Ordering::SeqCst));
        assert_eq!(fs::read(fs.path("vol/f")).unwrap(), written);
        assert_eq!(s.file_diagnostics(), [("vol/f".to_string(), Code::Changed)]);
        assert_eq!(s.classes(), classes, "{order:?}");
    }
}

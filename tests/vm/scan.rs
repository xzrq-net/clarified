//! From walk to planner model on real btrfs trees (docs/design.md
//! "Fingerprint", "Nominate", "Confirm", "Census input"). Every scenario
//! also feeds its model through the planner as an end-to-end sanity check.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use clarified::csum::compute;
use clarified::plan::{self, Census, CensusRef, ExtentKind, Plan, Role};
use clarified::scan::{self, AllocIdentity, Code, Diagnostic, Evidence, Options, Scan};
use clarified::sys::{CsumRangeKind, CsumType, get_csums};
use clarified::walk::{self, Inventory, Scope, default_fd_budget};

use crate::fixture::{
    BLOCK, BLOCK_USIZE, Btrfs, Config, USER, as_user, compressible_bytes, random_bytes,
};

/// A finished scan, with model files named by path relative to the mount.
struct Scanned {
    scan: Scan,
    mnt: PathBuf,
}

impl Scanned {
    /// Model file `file`'s path, relative to the mount point.
    fn rel(&self, file: plan::FileId) -> String {
        self.rel_of(self.scan.files[file.0])
    }

    fn rel_of(&self, id: walk::FileId) -> String {
        let path = PathBuf::from(OsStr::from_bytes(&self.scan.inventory.path(id)));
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
    fn classes(&self) -> Vec<Vec<String>> {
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

    fn file_diagnostics(&self) -> Vec<(String, Code)> {
        let mut out: Vec<_> = (self.scan.diagnostics.iter())
            .map(|d| match *d {
                Diagnostic::File { file, code, .. } => (self.rel_of(file), code),
                other => panic!("{other:?}"),
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

fn scan_with(fs: &Btrfs, paths: &[&str], options: Options) -> Scanned {
    let paths: Vec<PathBuf> = paths.iter().map(|p| fs.path(p)).collect();
    let scope = Scope::resolve(&paths, &[] as &[PathBuf]).unwrap();
    let scan = scan::scan(scope, default_fd_budget(), options).unwrap();
    assert_eq!(scan.walk_diagnostics, []);
    Scanned {
        scan,
        mnt: fs.root().to_owned(),
    }
}

/// A scan that leaves no file out.
fn scan(fs: &Btrfs, paths: &[&str]) -> Scanned {
    let s = scan_with(fs, paths, Options::default());
    assert_eq!(s.scan.diagnostics, []);
    s
}

fn strings(names: &[&[&str]]) -> Vec<Vec<String>> {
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
    assert_eq!(s.scan.evidence, Evidence::Confirmed);
    assert_eq!(s.scan.stats.confirm_bytes_read, 3 * 16 * BLOCK);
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
fn strong_csums_skip_confirmation() {
    let fs = Btrfs::with(Config {
        csum: "sha256",
        ..Config::default()
    });
    let data = random_bytes(3, 4 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["a", "b"]]));
    assert_eq!(s.scan.evidence, Evidence::Csum);
    assert_eq!(s.scan.stats.confirm_bytes_read, 0);
    assert_eq!(s.plan().groups.len(), 1);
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
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["a", "b"]]));
    assert_eq!(s.scan.stats.layout_shortcuts, 1);
    assert_eq!(s.scan.stats.confirm_shortcuts, 1);
    assert_eq!(s.scan.stats.confirm_bytes_read, 16 * BLOCK);
    // Both reference one allocation: nothing to retire it onto.
    assert_eq!(
        s.listed(s.census("a", 0)),
        [(Some("a".into()), 0), (Some("b".into()), 0)]
    );
    assert_eq!(s.plan().groups, []);

    // An independent copy is retired onto the shared allocation.
    fs.write("c", &data);
    fs.sync();
    let s = scan(&fs, &["."]);
    assert_eq!(s.classes(), strings(&[&["a", "b", "c"]]));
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
    assert_eq!(
        s.classes(),
        strings(&[&["alone/a", "alone/b"], &["snapped/a", "snapped/b"]])
    );
    for name in ["snapped/a", "snapped/b"] {
        let census = s.listed(s.census(name, 0));
        assert_eq!(census, [(None, 0), (Some(name.to_string()), 0)]);
    }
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
    assert_eq!(
        s.classes(),
        strings(&[&["u/a", "u/b", "u/c", "u/p", "u/r"]])
    );
    // FIEMAP can't tell an address from its reuse: no layout shortcuts.
    assert_eq!(s.scan.stats.layout_shortcuts, 0);
    assert_eq!(s.scan.stats.confirm_shortcuts, 0);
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
fn stale_bytes_past_eof_dont_split_a_class() {
    let fs = Btrfs::new();
    let original = random_bytes(13, 2 * BLOCK_USIZE);
    fs.write("truncated", &original);
    fs.sync();
    let len = BLOCK_USIZE + 100;
    OpenOptions::new()
        .write(true)
        .open(fs.path("truncated"))
        .unwrap()
        .set_len(len as u64)
        .unwrap();
    fs.write("fresh", &original[..len]);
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
    assert_eq!(s.classes(), strings(&[&["fresh", "truncated"]]));
    // Only the two partial EOF blocks were read.
    assert_eq!(s.scan.stats.fingerprint_bytes_read, 2 * 100);
    let plan = s.plan();
    assert_eq!(plan.groups.len(), 1);
    assert_eq!(plan.groups[0].logical_bytes(), len as u64);
}

/// `block` with byte `at` changed and four bytes from `fix` chosen so its
/// crc32c is unchanged. CRC is affine over GF(2), so the 32 bits at `fix`
/// can cancel any change.
fn forge_crc32c(block: &[u8], at: usize, fix: usize) -> Vec<u8> {
    let crc = |data: &[u8]| {
        let sum = compute(CsumType::Crc32c, data).unwrap();
        u32::from_le_bytes(sum.as_bytes().try_into().unwrap())
    };
    let target = crc(block);
    let mut out = block.to_vec();
    out[at] ^= 0x5a;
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

#[test]
fn crafted_crc32c_collision_is_split_off_by_confirm() {
    let fs = Btrfs::new();
    let data = random_bytes(14, 4 * BLOCK_USIZE);
    let forged: Vec<u8> = (data.chunks(BLOCK_USIZE))
        .flat_map(|block| forge_crc32c(block, 100, 200))
        .collect();
    assert_ne!(forged, data);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.write("forged", &forged);
    fs.sync();
    let csums = |name| {
        let file = fs.open(name);
        let mut ranges = get_csums(file.as_fd(), 0, 4 * BLOCK).unwrap();
        let range = ranges.next().unwrap().unwrap();
        range.csums().map(<[u8]>::to_vec).collect::<Vec<_>>()
    };
    assert_eq!(csums("a"), csums("forged"));

    let s = scan(&fs, &["."]);
    // All three were nominated together (one digest) and read to confirm.
    let digests: Vec<_> = s.scan.fingerprints.iter().map(|(_, f)| f.digest).collect();
    assert!(digests.len() == 3 && digests.iter().all(|d| *d == digests[0]));
    assert_eq!(s.scan.stats.confirm_bytes_read, 3 * 4 * BLOCK);
    assert_eq!(s.classes(), strings(&[&["a", "b"]]));
    assert_eq!(s.plan().groups.len(), 1);
}

/// The test hook: rewrites one byte of `victim` with its own value, which
/// changes nothing but mtime and ctime.
fn touch_victim(inventory: &Inventory, id: walk::FileId) {
    let path = inventory.path(id);
    if !path.ends_with(b"/victim") {
        return;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(OsStr::from_bytes(&path))
        .unwrap();
    let mut byte = [0];
    file.read_exact_at(&mut byte, 0).unwrap();
    file.write_all_at(&byte, 0).unwrap();
}

#[test]
fn file_changed_while_fingerprinted_is_left_out() {
    let fs = Btrfs::new();
    let data = random_bytes(15, 4 * BLOCK_USIZE);
    fs.write("victim", &data);
    fs.write("twin", &data);
    fs.sync();
    let options = Options {
        in_bracket: Some(touch_victim),
        ..Options::default()
    };
    let s = scan_with(&fs, &["."], options);
    assert_eq!(
        s.file_diagnostics(),
        [("victim".to_string(), Code::Changed)]
    );
    let fingerprinted: Vec<_> = s
        .scan
        .fingerprints
        .iter()
        .map(|(id, _)| s.rel_of(*id))
        .collect();
    assert_eq!(fingerprinted, ["twin"]);
    assert_eq!(s.classes(), [] as [Vec<String>; 0]);
    assert_eq!(s.plan().groups, []);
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
        // The partial EOF blocks were read to fingerprint; the data, to
        // confirm.
        assert_eq!(s.scan.stats.fingerprint_bytes_read, 2 * 100);
        assert_eq!(s.scan.stats.confirm_bytes_read, 2 * (BLOCK + 100));
        // Root mode retires one copy of each block; unprivileged mode, one
        // file onto the other.
        let groups = if unprivileged { 1 } else { 2 };
        assert_eq!(s.plan().groups.len(), groups, "{unprivileged}");
    }
}

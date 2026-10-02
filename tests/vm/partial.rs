//! Partial (extent-level) dedupe end to end, with the real binary
//! (docs/design.md "Nominate": extent-level, "Confirm", "Plan", P3, P5).
//!
//! Retirement is of whole allocations, so the fixtures write the data that
//! is to be shared as allocations of its own (a flush after each piece),
//! the way files that grow over time are laid out. Oracles are the tool's
//! own JSONL (checked by `Stream::parse`), FIEMAP physical addresses,
//! content hashes and the free-space delta after a commit.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use crate::cli::{Output, Stream, clarified, output, path_bytes, u64_of, user_command};
use crate::fixture::{BLOCK, BLOCK_USIZE, Btrfs, Config, USER, random_bytes};
use crate::scan::forge_crc32c;

const MIB: usize = 1 << 20;

/// Appends `pieces` to `rel` (created empty), committing each before the
/// next: every piece gets allocations of its own.
fn write_pieces(fs: &Btrfs, rel: &str, pieces: &[&[u8]]) {
    let mut file = File::create(fs.path(rel)).unwrap();
    for piece in pieces {
        file.write_all(piece).unwrap();
        file.sync_all().unwrap();
    }
}

/// The binary over the filesystem's root with `args`.
fn run_on(fs: &Btrfs, args: &[&str]) -> Output {
    let mut all: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    all.push(fs.root().as_os_str());
    clarified(&all)
}

/// [`run_on`] with `--json`, expecting exit `code`.
fn json(fs: &Btrfs, args: &[&str], code: i32) -> Stream {
    let mut all = args.to_vec();
    all.push("--json");
    let out = run_on(fs, &all);
    assert_eq!(out.code(), code, "{}", out.stderr);
    Stream::parse(&out)
}

fn hash(fs: &Btrfs, rel: &str) -> blake3::Hash {
    blake3::hash(&fs::read(fs.path(rel)).unwrap())
}

/// Physical address of each block of `rel` (`None` for holes and
/// unwritten extents).
fn blocks(fs: &Btrfs, rel: &str) -> Vec<Option<u64>> {
    let file = fs.open(rel);
    let size = file.metadata().unwrap().len();
    let mut out = vec![None; size.div_ceil(BLOCK) as usize];
    for e in clarified::sys::fiemap(std::os::fd::AsFd::as_fd(&file), 0, u64::MAX).unwrap() {
        if e.flags.contains(clarified::sys::FiemapFlags::UNWRITTEN) {
            continue;
        }
        let encoded = e.flags.contains(clarified::sys::FiemapFlags::ENCODED);
        for i in 0..e.length / BLOCK {
            let at = (e.logical / BLOCK + i) as usize;
            if at < out.len() {
                // A compressed extent's address is its allocation's start.
                out[at] = Some(if encoded {
                    e.physical
                } else {
                    e.physical + i * BLOCK
                });
            }
        }
    }
    out
}

/// The free-space delta is the retired data, give or take metadata (extent
/// and checksum items freed, extent items rewritten): at most 256 KiB.
fn assert_freed(freed: u64, retired: u64) {
    assert!(
        (retired..=retired + (256 << 10)).contains(&freed),
        "freed {freed}, retired {retired}"
    );
}

fn free_bytes(fs: &Btrfs) -> u64 {
    fs.sync();
    let st = rustix::fs::statvfs(fs.root()).unwrap();
    st.f_bfree * st.f_frsize
}

/// A candidate action: (destination path, offset, source path, offset,
/// length).
type Act = (Vec<u8>, u64, Vec<u8>, u64, u64);

/// Every candidate action.
fn actions(stream: &Stream) -> Vec<Act> {
    (stream.candidates().iter())
        .flat_map(|c| c["actions"].as_array().unwrap().clone())
        .map(|a| {
            let side = |s: &str| (path_bytes(&a[s]["file"]), u64_of(&a[s]["offset"]));
            let ((dst, dst_offset), (src, src_offset)) = (side("destination"), side("source"));
            (
                dst,
                dst_offset,
                src,
                src_offset,
                u64_of(&a["destination"]["length"]),
            )
        })
        .collect()
}

fn retired(stream: &Stream) -> u64 {
    u64_of(&stream.finished()["totals"]["retired_bytes"]["bytes"])
}

fn predicted(stream: &Stream) -> u64 {
    (stream.candidates().iter())
        .map(|c| u64_of(&c["predicted_retired_bytes"]["bytes"]))
        .sum()
}

/// Two VM images: vm2 is 1 MiB of its own, then vm1's first 20 MiB (written
/// over time, in 4 MiB pieces), then 1 MiB of its own. Report-only lists
/// the shifted range; apply retires vm2's copies (vm1's single allocation
/// has data of its own, so it stays), frees exactly that space, changes no
/// content, and a second run plans nothing.
#[test]
fn shifted_vm_images_share_their_common_range() {
    let fs = Btrfs::new();
    let vm1 = random_bytes(800, 24 * MIB);
    let (head, tail) = (random_bytes(801, MIB), random_bytes(802, MIB));
    fs.write("vm1.img", &vm1);
    let mut pieces: Vec<&[u8]> = vec![&head];
    pieces.extend(vm1[..20 * MIB].chunks(4 * MIB));
    pieces.push(&tail);
    write_pieces(&fs, "vm2.img", &pieces);
    fs.sync();
    let hashes = [hash(&fs, "vm1.img"), hash(&fs, "vm2.img")];

    let report = run_on(&fs, &[]);
    assert_eq!(report.code(), 0, "{}", report.stderr);
    let text = report.text();
    assert!(text.contains("whole-file and partial matching"), "{text}");
    assert!(
        text.contains("matching    equal ranges of 128 KiB or more, at any offset"),
        "{text}"
    );
    let vm1_path = fs.path("vm1.img");
    let vm2_path = fs.path("vm2.img");
    let pair = format!(
        "  {} ← {}   20 MiB, estimated retirement 20 MiB\n      1–21 MiB ← 0–20 MiB\n",
        vm2_path.display(),
        vm1_path.display()
    );
    assert!(text.contains(&pair), "{text}");

    let free_before = free_bytes(&fs);
    let applied = json(&fs, &["--apply"], 0);
    let done = actions(&applied);
    assert!(!done.is_empty());
    for (dst, dst_offset, src, src_offset, len) in &done {
        assert_eq!(dst, vm2_path.as_os_str().as_encoded_bytes());
        assert_eq!(src, vm1_path.as_os_str().as_encoded_bytes());
        assert_eq!(dst_offset - src_offset, MIB as u64, "shifted by the header");
        assert!(dst_offset + len <= 21 * MIB as u64);
    }
    for op in applied.operations() {
        for action in op["actions"].as_array().unwrap() {
            assert_eq!(action["outcome"], "ok", "{op}");
        }
    }
    assert_eq!(retired(&applied), 20 * MIB as u64);
    assert_eq!(predicted(&applied), 20 * MIB as u64);
    assert_freed(free_bytes(&fs) - free_before, 20 * MIB as u64);
    assert_eq!([hash(&fs, "vm1.img"), hash(&fs, "vm2.img")], hashes);
    let (b1, b2) = (blocks(&fs, "vm1.img"), blocks(&fs, "vm2.img"));
    assert_eq!(
        b2[256..256 + 5120],
        b1[..5120],
        "vm2's copy shares vm1's blocks"
    );

    let again = json(&fs, &["--apply"], 0);
    assert!(again.candidates().is_empty(), "converged");
    assert!(again.of_type("unretired").is_empty());
    // What is shared now is cut before confirmation: nothing is read again.
    let progress = again.of_type("progress");
    assert_eq!(u64_of(&progress.last().unwrap()["bytes_read"]), 0);
}

/// A rotated log and the live log it was the start of: the live one grew by
/// appends, so its first 8 MiB are allocations of their own. Whole-file
/// matching can't pair them (different sizes); partial matching retires one
/// copy of the 8 MiB.
#[test]
fn an_appended_log_shares_its_prefix_with_the_rotated_copy() {
    let fs = Btrfs::new();
    let old = random_bytes(810, 8 * MIB);
    let more = random_bytes(811, 2 * MIB + 1000);
    fs.write("log.1", &old);
    write_pieces(&fs, "log", &[&old, &more]);
    fs.sync();
    let hashes = [hash(&fs, "log"), hash(&fs, "log.1")];

    let whole = json(&fs, &["--whole-files"], 0);
    assert!(whole.candidates().is_empty());
    assert_eq!(whole.started()["policies"]["whole_files"], true);
    assert_eq!(whole.started()["sampling"]["status"], "disabled");
    assert_eq!(whole.finished()["sampling"]["status"], "disabled");

    let free_before = free_bytes(&fs);
    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(retired(&applied), 8 * MIB as u64);
    assert_freed(free_bytes(&fs) - free_before, 8 * MIB as u64);
    for (_, dst_offset, _, src_offset, len) in actions(&applied) {
        assert_eq!((dst_offset, src_offset), (0, 0));
        assert!(len <= 8 * MIB as u64);
    }
    assert_eq!([hash(&fs, "log"), hash(&fs, "log.1")], hashes);
    assert_eq!(blocks(&fs, "log")[..2048], blocks(&fs, "log.1")[..]);
    assert!(json(&fs, &["--apply"], 0).candidates().is_empty());
}

/// One file holding the same 2 MiB twice, in separate allocations: the
/// second copy is retired onto the first.
#[test]
fn duplicate_ranges_within_one_file_are_shared() {
    let fs = Btrfs::new();
    let a = random_bytes(820, 2 * MIB);
    let b = random_bytes(821, MIB);
    write_pieces(&fs, "f", &[&a, &b, &a]);
    let before = hash(&fs, "f");

    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(retired(&applied), 2 * MIB as u64);
    for (dst, _, src, _, _) in actions(&applied) {
        assert_eq!(dst, src, "within the file");
    }
    assert_eq!(hash(&fs, "f"), before);
    let b = blocks(&fs, "f");
    assert_eq!(b[..512], b[768..1280]);
    assert!(json(&fs, &["--apply"], 0).candidates().is_empty());
}

/// A bookend: `x` was written in one 4 MiB allocation, then had its middle
/// overwritten, so it references the allocation's two ends (and the
/// overwritten middle still takes space). `y` holds x's current content
/// and more of its own. Redirecting x's references frees the whole
/// allocation, the dead middle too.
#[test]
fn bookended_allocations_are_retired_whole() {
    let fs = Btrfs::new();
    let x = random_bytes(830, 4 * MIB);
    fs.write("x", &x);
    fs.sync();
    let middle = random_bytes(831, MIB);
    let at = 3 * MIB / 2;
    fs.write_at("x", at as u64, &middle);
    fs.sync();
    let mut y = x.clone();
    y[at..at + MIB].copy_from_slice(&middle);
    y.extend(random_bytes(832, MIB));
    fs.write("y", &y);
    fs.sync();
    let hashes = [hash(&fs, "x"), hash(&fs, "y")];

    let free_before = free_bytes(&fs);
    let applied = json(&fs, &["--apply"], 0);
    // The 4 MiB bookend and the 1 MiB that overwrote its middle.
    assert_eq!(retired(&applied), 5 * MIB as u64);
    assert_freed(free_bytes(&fs) - free_before, 5 * MIB as u64);
    assert_eq!([hash(&fs, "x"), hash(&fs, "y")], hashes);
    assert_eq!(blocks(&fs, "x")[..], blocks(&fs, "y")[..1024]);
    assert!(json(&fs, &["--apply"], 0).candidates().is_empty());
}

/// Compressible bytes that aren't periodic (each byte random below 16).
fn compressible(seed: u64, len: usize) -> Vec<u8> {
    random_bytes(seed, len)
        .into_iter()
        .map(|b| b & 0x0f)
        .collect()
}

/// A compressed copy and an uncompressed copy at another offset match: the
/// compressed blocks are read to hash them in the native csum domain. The
/// uncompressed allocation takes more space per byte, so it is the one
/// retired, onto the compressed extents.
#[test]
fn compressed_and_uncompressed_ranges_match() {
    let fs = Btrfs::new();
    let data = compressible(840, 4 * MIB);
    let head = random_bytes(841, MIB);
    write_pieces(&fs, "plain", &[&head, &data]);
    fs.remount("compress-force=zstd");
    fs.write("packed", &data);
    fs.sync();
    let hashes = [hash(&fs, "plain"), hash(&fs, "packed")];

    let applied = json(&fs, &["--apply"], 0);
    let read = applied.of_type("progress");
    let read = u64_of(&read.last().unwrap()["bytes_read"]);
    assert!(
        read >= data.len() as u64,
        "compressed blocks were read: {read}"
    );
    assert_eq!(retired(&applied), 4 * MIB as u64);
    for (dst, dst_offset, src, src_offset, _) in actions(&applied) {
        assert!(dst.ends_with(b"/plain") && src.ends_with(b"/packed"));
        assert_eq!(dst_offset - src_offset, MIB as u64);
    }
    assert_eq!([hash(&fs, "plain"), hash(&fs, "packed")], hashes);
    assert!(json(&fs, &["--apply"], 0).candidates().is_empty());
}

/// `h` has a hole and a preallocated range where `g` has written zeros,
/// between equal data. The data is shared; the hole and the prealloc stay
/// as they are, and no action touches them or g's zeros.
#[test]
fn holes_and_preallocated_ranges_never_become_references() {
    let fs = Btrfs::new();
    let (a, b, c) = (
        random_bytes(850, MIB),
        random_bytes(851, MIB),
        random_bytes(852, MIB),
    );
    let zeros = vec![0; MIB];
    for (i, piece) in [&a, &b, &c].into_iter().enumerate() {
        fs.write_at("h", (2 * i * MIB) as u64, piece);
        fs.sync();
    }
    fs.fallocate("h", 3 * MIB as u64, MIB as u64, false);
    write_pieces(&fs, "g", &[&a, &zeros, &b, &zeros, &c]);
    fs.sync();
    let hashes = [hash(&fs, "h"), hash(&fs, "g")];
    let unwritten = |name| {
        let b = blocks(&fs, name);
        (
            b[256..512].iter().all(Option::is_none),
            b[768..1024].iter().all(Option::is_none),
        )
    };
    assert_eq!(unwritten("h"), (true, true));

    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(retired(&applied), 3 * MIB as u64);
    let gaps = [
        (MIB as u64, 2 * MIB as u64),
        (3 * MIB as u64, 4 * MIB as u64),
    ];
    for (dst, dst_offset, src, src_offset, len) in actions(&applied) {
        for (path, offset) in [(dst, dst_offset), (src, src_offset)] {
            for (start, end) in gaps {
                assert!(
                    offset + len <= start || end <= offset,
                    "{path:?} {offset}+{len}"
                );
            }
        }
    }
    assert_eq!([hash(&fs, "h"), hash(&fs, "g")], hashes);
    assert_eq!(unwritten("h"), (true, true), "the hole and prealloc stay");
    let (h, g) = (blocks(&fs, "h"), blocks(&fs, "g"));
    for range in [0..256, 512..768, 1024..1280] {
        assert_eq!(h[range.clone()], g[range]);
    }
    assert!(json(&fs, &["--apply"], 0).candidates().is_empty());
}

/// A file of one block repeated, and files that start with a run of the
/// same block: the hash bucket overflows its per-file limit. The run stays
/// quick, reports the limit (coverage limited, exit 0), and still shares
/// what it found without changing content.
#[test]
fn periodic_and_hot_content_is_bounded_and_reported() {
    let fs = Btrfs::new();
    let block = random_bytes(860, BLOCK_USIZE);
    let periodic: Vec<u8> = block.repeat(16 * MIB / BLOCK_USIZE);
    write_pieces(
        &fs,
        "periodic",
        &periodic.chunks(4 * MIB).collect::<Vec<_>>(),
    );
    for i in 0..32 {
        let mut data = block.repeat(64);
        data.extend(random_bytes(861 + i, 256 << 10));
        fs.write(&format!("hot{i}"), &data);
    }
    fs.sync();
    let before = hash(&fs, "periodic");

    let started = Instant::now();
    // Very common content is a limit of the policy, not a failure: exit 0,
    // coverage `limited`, the limit listed.
    let applied = json(&fs, &["--apply"], 0);
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(60), "took {elapsed:?}");
    assert_eq!(applied.finished()["coverage"]["status"], "limited");
    let reasons = &applied.finished()["coverage"]["reasons"];
    assert!(
        reasons
            .as_array()
            .unwrap()
            .contains(&"bucket_capped".into()),
        "{reasons}"
    );
    let summary = &applied.finished()["sampling"];
    assert_eq!(summary["status"], "completed", "{summary}");
    assert!(u64_of(&summary["bucket_dropped"]) > 0, "{summary}");
    // The periodic file's later allocations are retired onto its first.
    assert!(
        retired(&applied) >= 12 * MIB as u64,
        "{}",
        retired(&applied)
    );
    assert_eq!(hash(&fs, "periodic"), before);
    for op in applied.operations() {
        for action in op["actions"].as_array().unwrap() {
            assert_eq!(action["outcome"], "ok", "{op}");
        }
    }
}

/// `b` holds a 2 MiB range of `a` at another offset, but with one block
/// replaced by a crafted one with the same crc32c. The block hashes match
/// throughout, so the matcher nominates the range; confirmation reads it,
/// finds it different, and nothing is planned: no kernel compare ever sees
/// the forged pairing.
#[test]
fn a_crafted_crc32c_collision_in_a_range_is_rejected_by_confirmation() {
    let fs = Btrfs::new();
    let a = random_bytes(870, 2 * MIB);
    let mut copy = a.clone();
    let forged = 100 * BLOCK_USIZE;
    let fake = forge_crc32c(&a[forged..forged + BLOCK_USIZE], 100, 200);
    copy[forged..forged + BLOCK_USIZE].copy_from_slice(&fake);
    assert_ne!(copy, a);
    fs.write("a", &a);
    write_pieces(&fs, "b", &[&random_bytes(871, MIB), &copy]);
    fs.sync();
    let hashes = [hash(&fs, "a"), hash(&fs, "b")];

    let applied = json(&fs, &["--apply"], 0);
    assert!(applied.candidates().is_empty(), "{:?}", actions(&applied));
    let summary = &applied.finished()["sampling"];
    assert_eq!(summary["status"], "completed", "{summary}");
    assert!(u64_of(&summary["classes"]) >= 1, "nominated: {summary}");
    assert_eq!(u64_of(&summary["confirmed"]), 0, "{summary}");
    assert_eq!([hash(&fs, "a"), hash(&fs, "b")], hashes);
}

/// `b` holds 1 MiB of `a` at another offset. `--min-size` above that finds
/// nothing, below it finds it; `--whole-files` finds nothing; sizes that
/// aren't block multiples, zero, or combined with --whole-files are usage
/// errors (exit 2).
#[test]
fn whole_files_and_min_size_shape_partial_matching() {
    let fs = Btrfs::new();
    let a = random_bytes(880, 4 * MIB);
    fs.write("a", &a);
    write_pieces(
        &fs,
        "b",
        &[
            &random_bytes(881, MIB),
            &a[MIB..2 * MIB],
            &random_bytes(882, MIB),
        ],
    );
    fs.sync();
    let found = |args: &[&str]| -> u64 { predicted(&json(&fs, args, 0)) };
    assert_eq!(found(&[]), MIB as u64);
    assert_eq!(found(&["--min-size", "512K"]), MIB as u64);
    assert_eq!(found(&["--min-size", "1M"]), MIB as u64);
    assert_eq!(found(&["--min-size", "2M"]), 0);
    let whole = json(&fs, &["--whole-files"], 0);
    assert!(whole.candidates().is_empty());
    let mid = json(&fs, &["--min-size", "512k"], 0);
    assert_eq!(mid.started()["policies"]["min_size"], 512 << 10);
    assert_eq!(mid.started()["policies"]["whole_files"], false);

    for (args, message) in [
        (
            &["--min-size", "1000"][..],
            "multiple of the filesystem's block size",
        ),
        (&["--min-size", "0"][..], "must be positive"),
        (&["--min-size", "1.5M"][..], "K, M or G"),
        (
            &["--whole-files", "--min-size", "1M"][..],
            "cannot be used with",
        ),
    ] {
        let out = run_on(&fs, args);
        assert_eq!(out.code(), 2, "{args:?}: {}", out.stderr);
        assert!(out.stderr.contains(message), "{args:?}: {}", out.stderr);
        assert!(out.stdout.is_empty());
    }
}

/// Unprivileged mode can't observe allocations, so it matches whole files
/// only, and says so.
#[test]
fn unprivileged_runs_match_whole_files_only() {
    let fs = Btrfs::new();
    let vm1 = random_bytes(890, 4 * MIB);
    fs.write("vm1.img", &vm1);
    write_pieces(&fs, "vm2.img", &[&random_bytes(891, MIB), &vm1]);
    fs.write("copy", &vm1);
    for name in ["vm1.img", "vm2.img", "copy"] {
        fs.chown(name, USER, USER);
    }
    fs.sync();
    let mut command = user_command(&["--json".as_ref(), fs.root().as_os_str()]);
    command.current_dir("/");
    let out = output(command);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(stream.started()["mode"], "unprivileged");
    assert_eq!(stream.started()["policies"]["whole_files"], true);
    assert_eq!(stream.started()["sampling"]["status"], "disabled");
    assert_eq!(stream.finished()["sampling"]["status"], "disabled");
    // The whole-file copy is planned; the shifted image is not.
    for (dst, _, src, _, len) in actions(&stream) {
        assert!(!dst.ends_with(b"vm2.img") && !src.ends_with(b"vm2.img"));
        assert_eq!(len, 4 * MIB as u64);
    }
    let human = output(user_command(&[fs.root().as_os_str()]));
    assert!(
        human.text().contains("partial matching needs root"),
        "{}",
        human.text()
    );
}

/// The checksum algorithms with no weakness skip reading to confirm, and
/// so does partial matching: its classes are confirmed by their block
/// hashes derived again. NODATASUM files have no stored csums at all: their
/// blocks are read, holes told from data by FIEMAP.
#[test]
fn strong_checksums_and_nodatasum_files_match_partially() {
    let fs = Btrfs::with(Config {
        csum: "sha256",
        ..Config::default()
    });
    let vm1 = random_bytes(900, 4 * MIB);
    fs.write("vm1.img", &vm1);
    write_pieces(&fs, "vm2.img", &[&random_bytes(901, MIB), &vm1]);
    fs.remount("nodatasum");
    fs.write("n1", &vm1);
    write_pieces(&fs, "n2", &[&random_bytes(902, MIB), &vm1]);
    fs.write_at("n3", 8 * MIB as u64, &vm1);
    fs.sync();
    let hashes: Vec<_> = ["vm1.img", "vm2.img", "n1", "n2", "n3"]
        .iter()
        .map(|f| hash(&fs, f))
        .collect();

    let applied = json(&fs, &["--apply"], 0);
    for c in applied.candidates() {
        for a in c["actions"].as_array().unwrap() {
            assert_eq!(a["evidence"], "csum");
        }
    }
    // vm2's copy (datasum), and of the three nodatasum copies two; never a
    // datasum file with a nodatasum one.
    assert_eq!(retired(&applied), 12 * MIB as u64);
    for (dst, _, src, _, _) in actions(&applied) {
        let datasum = |p: &[u8]| p.ends_with(b".img");
        assert_eq!(datasum(&dst), datasum(&src));
    }
    let after: Vec<_> = ["vm1.img", "vm2.img", "n1", "n2", "n3"]
        .iter()
        .map(|f| hash(&fs, f))
        .collect();
    assert_eq!(after, hashes);
    assert!(
        blocks(&fs, "n3")[..2048].iter().all(Option::is_none),
        "n3's hole stays"
    );
    assert!(json(&fs, &["--apply"], 0).candidates().is_empty());
}

/// Files with exactly another's extents (a reflink copy, a snapshot's
/// unchanged file) are matched once, through that file, and join its
/// matches: retiring vm2's allocations needs every reference to them
/// redirected, the reflink's and the snapshot's too.
#[test]
fn identical_layouts_are_matched_once_and_redirected_together() {
    let fs = Btrfs::new();
    fs.subvolume("vol");
    let vm1 = random_bytes(920, 8 * MIB);
    fs.write("vm1.img", &vm1);
    let mut pieces: Vec<&[u8]> = vec![&vm1[..MIB]];
    pieces.extend(vm1[..6 * MIB].chunks(2 * MIB));
    write_pieces(&fs, "vol/vm2.img", &pieces);
    fs.reflink("vol/vm2.img", "vol/vm2-clone.img");
    fs.sync();
    fs.snapshot("vol", "snap", false);
    fs.sync();
    let names = [
        "vm1.img",
        "vol/vm2.img",
        "vol/vm2-clone.img",
        "snap/vm2.img",
        "snap/vm2-clone.img",
    ];
    let hashes: Vec<_> = names.iter().map(|f| hash(&fs, f)).collect();

    let applied = json(&fs, &["--apply"], 0);
    let summary = &applied.finished()["sampling"];
    assert_eq!(summary["status"], "completed", "{summary}");
    assert_eq!(u64_of(&summary["files"]), 2, "{summary}");
    assert_eq!(u64_of(&summary["mirrors"]), 3, "{summary}");
    // vm2's three 2 MiB allocations, each referenced by four files; and
    // its 1 MiB head (vm1's start again) too, sourced from vm1.
    assert_eq!(retired(&applied), 7 * MIB as u64);
    // vm2 holds vm1's start at two offsets: the closure of those classes is
    // uncertain, and the run says so (an info notice, not a coverage loss).
    let uncertain: Vec<_> = (applied.diagnostics().into_iter())
        .filter(|d| d["reason"] == "uncertain_matches")
        .collect();
    assert_eq!(uncertain.len(), 1);
    assert_eq!(uncertain[0]["severity"], "info");
    assert!(u64_of(&summary["uncertain_bytes"]) > 0, "{summary}");
    let after: Vec<_> = names.iter().map(|f| hash(&fs, f)).collect();
    assert_eq!(after, hashes);
    let vm1_blocks = blocks(&fs, "vm1.img");
    for name in &names[1..] {
        let b = blocks(&fs, name);
        assert_eq!(b[256..1792], vm1_blocks[..1536], "{name}");
    }
    assert!(json(&fs, &["--apply"], 0).candidates().is_empty());
}

/// The cache file of `fs`.
fn cache_path(fs: &Btrfs) -> std::path::PathBuf {
    let uuid = clarified::sys::fs_info(fs.root_fd()).unwrap().uuid();
    format!("/var/cache/clarified/{uuid}.cache").into()
}

/// Rewrites a version 5 cache file as version 1: the same fingerprints and
/// rejections, without the checksum type and sector size header fields or
/// the later sections, resealed.
fn downgrade_to_v1(path: &std::path::Path) {
    let v5 = fs::read(path).unwrap();
    assert_eq!(&v5[16..24], &[5, 0, 0, 0, 7, 0, 0, 0]);
    let mut at = 88;
    for _ in 0..2 {
        let len = u64::from_le_bytes(v5[at + 8..at + 16].try_into().unwrap());
        at += 24 + len as usize;
    }
    assert_eq!(&v5[at..at + 4], &3u32.to_le_bytes());
    let mut v1 = v5[..80].to_vec();
    v1.extend(&v5[88..at]);
    v1[16..24].copy_from_slice(&[1, 0, 0, 0, 2, 0, 0, 0]);
    let len = (v1.len() + 32) as u64;
    v1[40..48].copy_from_slice(&len.to_le_bytes());
    let trailer = blake3::hash(&v1);
    v1.extend(trailer.as_bytes());
    // In place: the same trusted inode, owner and mode.
    let file = OpenOptions::new().write(true).open(path).unwrap();
    file.set_len(0).unwrap();
    file.write_all_at(&v1, 0).unwrap();
}

/// The first run that samples chooses M for its memory and pins it; later
/// runs keep it, unless their budget no longer holds it: then a coarser M
/// is pinned instead, with a notice (never a finer one). Without the cache, M is
/// chosen anew each run, and isn't pinned. A version 1 cache keeps its
/// rejections (its fingerprints are of an unrecorded checksum algorithm),
/// has no policy pinned yet, and is written back as version 5 with the
/// run's choice.
#[test]
fn the_sampling_policy_is_pinned_and_a_version_1_cache_is_migrated() {
    let fs = Btrfs::new();
    let vm1 = random_bytes(930, 4 * MIB);
    fs.write("vm1.img", &vm1);
    write_pieces(&fs, "vm2.img", &[&random_bytes(931, MIB), &vm1]);
    let pair = random_bytes(932, 64 << 10);
    fs.write("c1", &pair);
    fs.write("c2", &pair);
    fs.sync();
    let run = |args: &[&str], budget: u64| {
        let mut all: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        all.extend([OsStr::new("--json"), fs.root().as_os_str()]);
        let mut command = crate::cli::command(&all);
        command.env("CLARIFIED_TEST_INDEX_BYTES", budget.to_string());
        let out = output(command);
        assert!(matches!(out.code(), 0 | 3), "{}", out.stderr);
        Stream::parse(&out)
    };
    let sampling = |stream: &Stream| -> (u64, bool) {
        let s = &stream.started()["sampling"];
        assert_eq!(s["status"], "enabled", "{s}");
        let pinned = s["pinned"].as_bool().unwrap();
        let cache = stream.started()["cache"]["status"] == "ready";
        let pin = match (pinned, cache) {
            (true, _) => "cached",
            (false, true) => "new",
            (false, false) => "none",
        };
        assert_eq!(s["pin"], pin, "{s}");
        (u64_of(&s["modulus"]), pinned)
    };
    let (tiny, ample) = (64 * clarified::extent::BYTES_PER_ENTRY as u64, 1 << 30);

    let first = run(&[], tiny);
    let (m, pinned) = sampling(&first);
    assert!(m > 1 && !pinned, "{m} {pinned}");
    assert_eq!(first.started()["sampling"]["index_entries"], 64);
    let second = run(&[], ample);
    assert_eq!(sampling(&second), (m, true));
    let unpinned = run(&["--no-cache"], ample);
    assert_eq!(sampling(&unpinned), (1, false));
    // c1 and c2's fingerprints; a version 1 file has them, but they go.
    assert!(u64_of(&second.finished()["cache"]["entries"]) >= 2);

    downgrade_to_v1(&cache_path(&fs));
    let migrated = run(&[], ample);
    assert_eq!(migrated.started()["cache"]["status"], "ready");
    // An older format's checksum-derived records are dropped, and said so.
    assert!(
        (migrated.of_type("diagnostic").iter()).any(|d| d["reason"] == "cache_derived_dropped"),
        "{:?}",
        migrated.of_type("diagnostic")
    );
    assert_eq!(u64_of(&migrated.started()["cache"]["entries"]), 0);
    assert_eq!(
        sampling(&migrated),
        (1, false),
        "chosen anew, for this memory"
    );
    assert_eq!(migrated.finished()["cache"]["status"], "saved");
    let bytes = fs::read(cache_path(&fs)).unwrap();
    assert_eq!(
        &bytes[16..20],
        &5u32.to_le_bytes(),
        "written back as version 5"
    );
    // A pinned M the budget no longer holds is re-pinned coarser, with a
    // notice: never left to fill the index run after run.
    let shrunk = run(&[], tiny);
    assert_eq!(sampling(&shrunk), (m, false));
    let warnings = shrunk.started()["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["reason"] == "sampling_repinned"
            && !w["message"].as_str().unwrap().contains("  ")),
        "{warnings:?}"
    );
    assert_eq!(sampling(&run(&[], ample)), (m, true), "never refined");

    // A policy an older clarified pinned (an older algorithm version) is
    // superseded, with a notice, never a reason to stop using the cache.
    let path = cache_path(&fs);
    let mut bytes = fs::read(&path).unwrap();
    // Past the fingerprint and rejection sections: section 3's record.
    let mut at = 88;
    for _ in 0..2 {
        let len = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
        at += 24 + len as usize;
    }
    assert_eq!(&bytes[at..at + 4], &3u32.to_le_bytes());
    let version = at + 24;
    let current = clarified::extent::SamplingPolicy::VERSION;
    assert_eq!(&bytes[version..version + 4], &current.to_le_bytes());
    bytes[version..version + 4].copy_from_slice(&(current - 1).to_le_bytes());
    let end = bytes.len() - 32;
    let trailer = blake3::hash(&bytes[..end]);
    bytes[end..].copy_from_slice(trailer.as_bytes());
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all_at(&bytes, 0).unwrap();
    let repinned = run(&[], ample);
    assert_eq!(repinned.started()["cache"]["status"], "ready");
    assert_eq!(repinned.started()["sampling"]["pin"], "new");
    let warning = &repinned.started()["warnings"][0];
    assert_eq!(warning["reason"], "cache_version", "{warning}");
    assert!(
        warning["message"]
            .as_str()
            .unwrap()
            .contains(&format!("policy v{} is from an older", current - 1)),
        "{warning}"
    );
    assert_eq!(sampling(&run(&[], ample)), (1, true));
}

/// Census before confirm, for partial matches too: both copies of the
/// range are also referenced by a read-only snapshot, so neither can be
/// retired. That is clear before confirmation, so the range isn't read; it
/// is reported unretired, with checksum-only equality.
#[test]
fn a_range_pinned_by_a_read_only_snapshot_is_not_read_to_confirm() {
    let fs = Btrfs::new();
    fs.subvolume("vol");
    let vm1 = random_bytes(950, 4 * MIB);
    fs.write("vol/vm1.img", &vm1);
    write_pieces(&fs, "vol/vm2.img", &[&random_bytes(951, MIB), &vm1]);
    fs.sync();
    fs.snapshot("vol", "snap", true);
    fs.sync();

    let report = json(&fs, &[], 0);
    assert!(report.candidates().is_empty());
    let last = report.of_type("progress");
    assert_eq!(
        u64_of(&last.last().unwrap()["bytes_read"]),
        0,
        "nothing read"
    );
    let unretired = report.of_type("unretired");
    let pinned: Vec<_> = (unretired.iter())
        .filter(|u| u["reason"] == "source_only")
        .collect();
    assert!(!pinned.is_empty(), "{unretired:?}");
    for u in pinned {
        assert_eq!(u["equality"], "unconfirmed", "{u}");
        assert_eq!(u["detail"], "readonly_subvolume", "{u}");
    }
}

/// Convergence however copies happen to be laid out: A and B are equal,
/// their first MiB already shared, their tails separate; C holds that first
/// MiB inside a larger allocation of its own. The first run retires both
/// the duplicate tail and the shared first MiB (onto C, redirecting A's and
/// B's references together); the second, where A and B are now laid out
/// identically, plans nothing.
#[test]
fn shared_copies_are_redirected_together_so_a_second_run_plans_nothing() {
    let fs = Btrfs::new();
    let (head, tail) = (random_bytes(970, MIB), random_bytes(971, MIB));
    write_pieces(&fs, "a", &[&head, &tail]);
    fs.reflink("a", "b");
    fs.write_at("b", MIB as u64, &tail);
    let mut c = random_bytes(972, MIB / 2);
    c.extend(&head);
    c.extend(random_bytes(973, MIB / 2));
    fs.write("c", &c);
    fs.sync();
    let hashes = [hash(&fs, "a"), hash(&fs, "b"), hash(&fs, "c")];

    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(retired(&applied), 2 * MIB as u64);
    assert_eq!([hash(&fs, "a"), hash(&fs, "b"), hash(&fs, "c")], hashes);
    let again = json(&fs, &["--apply"], 0);
    assert!(again.candidates().is_empty(), "{:?}", actions(&again));
}

/// Convergence when apply itself makes copies share: A and B are equal
/// files, C holds their content followed by data of its own. Whichever of
/// A and B the first run redirects onto the other, both end up on C's copy
/// in that run; a second run finds nothing more.
#[test]
fn copies_shared_by_one_round_still_reach_the_kept_copy() {
    let fs = Btrfs::new();
    let x = random_bytes(990, MIB);
    fs.write("a", &x);
    fs.write("b", &x);
    let mut c = x.clone();
    c.extend(random_bytes(991, MIB));
    fs.write("c", &c);
    fs.sync();
    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(retired(&applied), 2 * MIB as u64);
    let again = json(&fs, &["--apply"], 0);
    assert!(again.candidates().is_empty(), "{:?}", actions(&again));
    assert_eq!(blocks(&fs, "a"), blocks(&fs, "c")[..256]);
    assert_eq!(blocks(&fs, "b"), blocks(&fs, "c")[..256]);
}

/// The same with copies that share part of their range already: A and B
/// share their first MiB and not their second; C holds both MiBs inside a
/// larger allocation.
#[test]
fn partly_shared_copies_converge_in_one_run() {
    let fs = Btrfs::new();
    let (head, tail) = (random_bytes(992, MIB), random_bytes(993, MIB));
    write_pieces(&fs, "a", &[&head, &tail]);
    fs.reflink("a", "b");
    fs.write_at("b", MIB as u64, &tail);
    let mut c = random_bytes(994, MIB / 2);
    c.extend(&head);
    c.extend(&tail);
    c.extend(random_bytes(995, MIB / 2));
    fs.write("c", &c);
    fs.sync();
    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(retired(&applied), 3 * MIB as u64);
    let again = json(&fs, &["--apply"], 0);
    assert!(again.candidates().is_empty(), "{:?}", actions(&again));
}

/// Makes `len` bytes of `dst` at `dst_offset` share `src`'s at
/// `src_offset` (FICLONERANGE).
fn clone_range(fs: &Btrfs, src: &str, src_offset: u64, dst: &str, dst_offset: u64, len: u64) {
    use std::os::fd::AsRawFd;
    let source = fs.open(src);
    let target = OpenOptions::new().write(true).open(fs.path(dst)).unwrap();
    let range = libc::file_clone_range {
        src_fd: i64::from(source.as_raw_fd()),
        src_offset,
        src_length: len,
        dest_offset: dst_offset,
    };
    // SAFETY: FICLONERANGE reads one file_clone_range.
    let done = unsafe { libc::ioctl(target.as_raw_fd(), libc::FICLONERANGE, &range) };
    assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
}

/// Convergence when another class makes copies of one range diverge: b's
/// last 128 KiB is a reflink of d's, but b's copy is also equal to b's own
/// start, and d's to c's. Redirecting those moves the two reflinked copies
/// apart, and only an edge between them then lets c's copy go too: a second
/// run must not find what the first could have.
#[test]
fn copies_that_diverge_through_other_classes_still_converge() {
    let fs = Btrfs::new();
    let k = 128 << 10;
    let (x, y) = (random_bytes(1000, k), random_bytes(1001, k));
    let mut a = y.clone();
    a.extend(random_bytes(1002, BLOCK_USIZE));
    write_pieces(&fs, "a", &[&a]);
    let mut b = y.repeat(3);
    b.extend(random_bytes(1003, BLOCK_USIZE));
    write_pieces(&fs, "b", &[&b]);
    write_pieces(&fs, "c", &[&y, &x, &x]);
    let mut d = x.clone();
    d.extend(&y);
    d.extend(random_bytes(1004, 4 * k));
    write_pieces(&fs, "d", &[&d]);
    let d_file = OpenOptions::new().write(true).open(fs.path("d")).unwrap();
    d_file.set_len(2 * k as u64).unwrap();
    d_file.sync_all().unwrap();
    clone_range(&fs, "d", k as u64, "b", 2 * k as u64, k as u64);
    fs.sync();
    let names = ["a", "b", "c", "d"];
    let hashes: Vec<_> = names.iter().map(|f| hash(&fs, f)).collect();

    // The matcher must visit a, b, c, d in that order: a directory walk
    // follows btrfs directory order and can produce different classes.
    let run = || {
        let paths = names.map(|name| fs.path(name));
        let mut args = vec![
            OsStr::new("--json"),
            OsStr::new("--apply"),
            OsStr::new("--no-cache"),
        ];
        args.extend(paths.iter().map(|path| path.as_os_str()));
        let out = clarified(&args);
        assert_eq!(out.code(), 0, "{}", out.stderr);
        Stream::parse(&out)
    };
    let applied = run();
    let after: Vec<_> = names.iter().map(|f| hash(&fs, f)).collect();
    assert_eq!(after, hashes);
    let again = run();
    assert!(again.candidates().is_empty(), "{:?}", actions(&again));
    assert_eq!(retired(&applied), MIB as u64);
}

/// A huge sparse file costs its data, not its size: a 1 TiB file with 1 MiB
/// of data at its end matches that data elsewhere, quickly.
#[test]
fn huge_sparse_files_are_matched_by_their_data() {
    let fs = Btrfs::new();
    let data = random_bytes(980, MIB);
    let far = (1u64 << 40) - MIB as u64;
    fs.write_at("sparse", far, &data);
    write_pieces(&fs, "dense", &[&random_bytes(981, MIB), &data]);
    fs.sync();
    let started = Instant::now();
    let applied = json(&fs, &["--apply"], 0);
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(retired(&applied), MIB as u64);
    for (_, dst_offset, _, src_offset, _) in actions(&applied) {
        assert!([dst_offset, src_offset].contains(&far));
    }
}

/// The binary with `args` (and --json) over the filesystem's root, with an
/// index memory budget of `budget` bytes.
fn json_budget(fs: &Btrfs, args: &[&str], budget: u64) -> Stream {
    let mut all: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    all.extend([OsStr::new("--json"), fs.root().as_os_str()]);
    let mut command = crate::cli::command(&all);
    command.env("CLARIFIED_TEST_INDEX_BYTES", budget.to_string());
    let out = output(command);
    assert!(matches!(out.code(), 0 | 3), "{}", out.stderr);
    Stream::parse(&out)
}

/// A memory budget that can't hold any index leaves partial matching off:
/// the run matches whole files only, says so up front, and reports the
/// coverage lost as `memory_limit` (incomplete, exit 3), as it does when
/// the budget costs some partial matches.
#[test]
fn partial_matching_that_cannot_start_leaves_coverage_incomplete() {
    let fs = Btrfs::new();
    let data = random_bytes(1040, 256 << 10);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let mut command = crate::cli::command(&[OsStr::new("--json"), fs.root().as_os_str()]);
    command.env("CLARIFIED_TEST_INDEX_BYTES", "0");
    let out = output(command);
    assert_eq!(out.code(), 3, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let started = stream.started();
    assert_eq!(started["policies"]["whole_files"], true, "{started}");
    assert_eq!(started["policies"]["min_size"], 0, "{started}");
    assert_eq!(started["sampling"]["status"], "disabled", "{started}");
    let warnings = started["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["reason"] == "memory_limit"),
        "{warnings:?}"
    );
    let lost: Vec<&serde_json::Value> = (stream.of_type("diagnostic").into_iter())
        .filter(|d| d["reason"] == "memory_limit")
        .collect();
    assert_eq!(lost.len(), 1, "{lost:?}");
    assert_eq!(lost[0]["severity"], "warning");
    let finished = stream.finished();
    assert_eq!(
        finished["coverage"],
        serde_json::json!({"status": "incomplete", "reasons": ["memory_limit"]})
    );
    assert_eq!(finished["sampling"]["status"], "disabled");
    assert_eq!(finished["reason_counts"]["memory_limit"], 1);
    // Whole files are still matched.
    assert_eq!(stream.candidates().len(), 1);
}

fn bytes_read(stream: &Stream) -> u64 {
    let progress = stream.of_type("progress");
    u64_of(&progress.last().unwrap()["bytes_read"])
}

/// Production-like sampling: a small memory budget pins M > 1 (here as a
/// big filesystem on a modest machine would), and with that M a shifted
/// 16 MiB range is still found (4096 distinct blocks: certain for any
/// M ≤ 512), retired, and a second run plans nothing.
#[test]
fn sampled_matching_finds_long_ranges_and_converges() {
    let fs = Btrfs::new();
    let vm1 = random_bytes(1010, 20 * MIB);
    fs.write("vm1.img", &vm1);
    let mut pieces: Vec<&[u8]> = vec![&vm1[..MIB]];
    pieces.extend(vm1[2 * MIB..18 * MIB].chunks(4 * MIB));
    write_pieces(&fs, "vm2.img", &pieces);
    fs.sync();
    let tiny = 64 * clarified::extent::BYTES_PER_ENTRY as u64;
    let first = json_budget(&fs, &[], tiny);
    let m = u64_of(&first.started()["sampling"]["modulus"]);
    assert!(m >= 8, "M = {m}");
    let ample = 1 << 30;
    let applied = json_budget(&fs, &["--apply"], ample);
    assert_eq!(applied.started()["sampling"]["pin"], "cached");
    assert_eq!(u64_of(&applied.started()["sampling"]["modulus"]), m);
    assert_eq!(applied.finished()["coverage"]["status"], "complete");
    // vm2's four 4 MiB pieces of vm1 (its first MiB is vm1's too).
    assert!(
        retired(&applied) >= 16 * MIB as u64,
        "{}",
        retired(&applied)
    );
    let again = json_budget(&fs, &["--apply"], ample);
    assert!(again.candidates().is_empty(), "{:?}", actions(&again));
}

/// A class with more distinct copies than pairwise runs allow is planned
/// as one run, a star: the run says so, as a limit (exit 0).
#[test]
fn classes_past_pairwise_planning_are_reported_as_a_limit() {
    let fs = Btrfs::new();
    let range = random_bytes(1020, 128 << 10);
    for i in 0..40 {
        let mut data = range.clone();
        data.extend(random_bytes(1021 + i, 64 << 10));
        fs.write(&format!("f{i}"), &data);
    }
    fs.sync();
    let report = json(&fs, &[], 0);
    assert_eq!(report.finished()["coverage"]["status"], "limited");
    let reasons = &report.finished()["coverage"]["reasons"];
    assert_eq!(reasons, &serde_json::json!(["class_size_limit"]));
    assert_eq!(report.finished()["sampling"]["star_classes"], 1);
    assert_eq!(report.finished()["knowledge"]["status"], "complete");
    let human = run_on(&fs, &[]);
    assert_eq!(human.code(), 0);
    assert!(
        human
            .text()
            .contains("coverage limited: partial matching skipped some pairings"),
        "{}",
        human.text()
    );
}

/// Confirmation reads a class's ranges once: a second report-only run takes
/// their digests from the cache, and so does a run over a class too large
/// to cut, once it has converged.
#[test]
fn confirmation_digests_are_cached_and_large_converged_classes_read_nothing() {
    let fs = Btrfs::new();
    let range = random_bytes(1030, 128 << 10);
    for i in 0..70 {
        let mut file = File::create(fs.path(&format!("f{i}"))).unwrap();
        for piece in [&range, &random_bytes(1031 + i, 64 << 10)] {
            file.write_all(piece).unwrap();
            file.sync_all().unwrap();
        }
    }
    fs.sync();
    let first = json(&fs, &[], 0);
    assert!(
        bytes_read(&first) >= 70 * (128 << 10),
        "{}",
        bytes_read(&first)
    );
    let second = json(&fs, &[], 0);
    assert_eq!(bytes_read(&second), 0, "digests from the cache");
    json(&fs, &["--apply"], 0);
    let converged = json(&fs, &["--apply"], 0);
    assert_eq!(bytes_read(&converged), 0);
    // Without the cache the same run reads the ranges again.
    assert_eq!(
        json(&fs, &["--no-cache"], 0).started()["sampling"]["pin"],
        "none"
    );
    let human = run_on(&fs, &["--no-cache"]);
    let text = human.text();
    assert!(text.contains("for this run only (no cache)"), "{text}");
    assert!(!text.contains("kept in the cache"), "{text}");
}

/// What partial matching read to hash blocks (streams and lookups).
fn matching_read(stream: &Stream) -> u64 {
    u64_of(&stream.finished()["sampling"]["bytes_read"])
}

/// Compressed blocks have no stored csums, so partial matching hashes them
/// by reading; the cache keeps those hashes per file and content marker.
/// An unchanged rerun reads nothing; a changed file is read again, alone;
/// a re-chosen sampling policy keeps them (they are csums of content,
/// whatever the policy).
#[test]
fn hashes_of_compressed_blocks_are_cached_per_file() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["compress-force=zstd"],
        ..Config::default()
    });
    let data = compressible(1040, 8 * MIB);
    fs.write("a", &data);
    let mut b = compressible(1041, MIB);
    b.extend(&data);
    fs.write("b", &b);
    fs.sync();

    let first = json(&fs, &[], 0);
    let streamed = matching_read(&first);
    assert!(streamed >= (data.len() + b.len()) as u64, "{streamed}");
    assert!(!first.candidates().is_empty());
    let second = json(&fs, &[], 0);
    assert_eq!(matching_read(&second), 0, "hashes from the cache");
    assert_eq!(bytes_read(&second), 0, "and confirmation digests too");
    assert_eq!(actions(&second), actions(&first), "the same plan");

    // b grows: its marker changes, so b alone is hashed again.
    let mut file = OpenOptions::new().append(true).open(fs.path("b")).unwrap();
    file.write_all(&compressible(1042, MIB)).unwrap();
    drop(file);
    fs.sync();
    let changed = json(&fs, &[], 0);
    let read = matching_read(&changed);
    assert!(
        (b.len() as u64..(b.len() + data.len()) as u64).contains(&read),
        "{read}"
    );
    assert!(!changed.candidates().is_empty());

    // Another sampling policy (an older one pinned, so re-chosen): the
    // block hashes still hold.
    let path = cache_path(&fs);
    let mut bytes = fs::read(&path).unwrap();
    let mut at = 88;
    for _ in 0..2 {
        let len = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
        at += 24 + len as usize;
    }
    let version = at + 24;
    bytes[version..version + 4].copy_from_slice(&4u32.to_le_bytes());
    let end = bytes.len() - 32;
    let trailer = blake3::hash(&bytes[..end]);
    bytes[end..].copy_from_slice(trailer.as_bytes());
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all_at(&bytes, 0)
        .unwrap();
    let repinned = json(&fs, &[], 0);
    assert_eq!(repinned.started()["sampling"]["pin"], "new");
    assert_eq!(matching_read(&repinned), 0);
}

/// Whether a diverged clone rewrote `block`: about `per_mille` in 1000 of
/// those from `head` on, scattered (a hash of the block, no pattern).
fn rewritten(seed: u64, head: u64, per_mille: u64, block: u64) -> bool {
    let mut x = (seed ^ block.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1;
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    block >= head && x % 1000 < per_mille
}

/// `base.img`, `len` bytes, and `clone.img`: a full copy (allocations of
/// its own), then blocks [`rewritten`] in place, the way a VM writes to its
/// disk after cloning. Returns the number of blocks rewritten.
fn diverged_clone(fs: &Btrfs, len: usize, rewrite: impl Fn(u64) -> bool, seed: u64) -> u64 {
    const CHUNK: usize = 8 * MIB;
    let files = ["base.img", "clone.img"].map(|name| File::create(fs.path(name)).unwrap());
    for i in 0..len / CHUNK {
        let data = random_bytes(seed * 1000 + i as u64, CHUNK);
        for mut file in &files {
            file.write_all(&data).unwrap();
        }
    }
    for file in &files {
        file.sync_all().unwrap();
    }
    let clone = OpenOptions::new()
        .write(true)
        .open(fs.path("clone.img"))
        .unwrap();
    let mut count = 0;
    for block in (0..(len / BLOCK_USIZE) as u64).filter(|&b| rewrite(b)) {
        let data = random_bytes(seed * 1_000_000 + block, BLOCK_USIZE);
        clone.write_all_at(&data, block * BLOCK).unwrap();
        count += 1;
    }
    clone.sync_all().unwrap();
    fs.sync();
    count
}

/// Bytes of the candidates' destination ranges.
fn planned(stream: &Stream) -> u64 {
    actions(stream).iter().map(|a| a.4).sum()
}

/// A 512 MiB VM image and a clone of it with scattered 4 KiB rewrites. The
/// equal ranges between rewrites are mostly shorter than --min-size; they
/// are found by bridging across the rewrites from an equal run at least
/// that long. At 1% and 0.1% the default run plans every equal block,
/// retires all of the clone's copy, frees that space, changes no content,
/// and a second run plans and reads nothing. At 30% with an untouched first
/// MiB to start from, it plans only equal blocks, as far as the
/// fragmentation bound allows, and converges; at 30% throughout (no 128 KiB
/// equal run) nothing is found, quickly.
#[test]
fn scattered_rewrites_of_a_cloned_vm_image_are_bridged() {
    const LEN: u64 = 512 * MIB as u64;
    // (rewritten in 1000, from block, seed)
    for (per_mille, head, seed) in [
        (10, 0, 1100),
        (1, 0, 1101),
        (300, 256, 1102),
        (300, 0, 1103),
    ] {
        let fs = Btrfs::with(Config {
            image_bytes: 3 << 30,
            ..Config::default()
        });
        let rewrite = |b| rewritten(seed, head, per_mille, b);
        let count = diverged_clone(&fs, LEN as usize, rewrite, seed);
        let hashes = [hash(&fs, "base.img"), hash(&fs, "clone.img")];
        let free_before = free_bytes(&fs);
        let started = Instant::now();
        let applied = json(&fs, &["--apply"], 0);
        let took = started.elapsed();
        let freed = free_bytes(&fs) - free_before;
        let case = format!(
            "{per_mille}/1000 from block {head}: {count} blocks rewritten; {took:?}; \
             {} actions over {} bytes; retired {}, freed {freed}; read {}",
            actions(&applied).len(),
            planned(&applied),
            retired(&applied),
            matching_read(&applied),
        );
        eprintln!("{case}");
        assert_eq!(
            [hash(&fs, "base.img"), hash(&fs, "clone.img")],
            hashes,
            "{case}"
        );
        assert!(took < Duration::from_secs(120), "{case}");
        assert_eq!(applied.finished()["coverage"]["status"], "complete");
        for op in applied.operations() {
            for action in op["actions"].as_array().unwrap() {
                assert_eq!(action["outcome"], "ok", "{op}");
            }
        }
        // Only equal ranges: blocks the clone kept, at the same offsets.
        for (_, dst_offset, _, src_offset, len) in actions(&applied) {
            assert_eq!(dst_offset, src_offset, "{case}");
            for b in dst_offset / BLOCK..(dst_offset + len).div_ceil(BLOCK) {
                assert!(!rewrite(b), "block {b}: {case}");
            }
        }
        if head == 0 && per_mille == 300 {
            assert!(applied.candidates().is_empty(), "{case}");
            continue;
        }
        if per_mille == 300 {
            // Equal ranges are found throughout, but how much the plan takes
            // depends on the clone's layout (how writeback grouped its
            // rewrites): the fragmentation bound refuses some redirections.
            // What it plans it retires, exactly.
            assert_eq!(predicted(&applied), retired(&applied), "{case}");
            for u in applied.of_type("unretired") {
                let reason = u["reason"].as_str().unwrap();
                assert!(["no_source", "fragmentation"].contains(&reason), "{u}");
            }
        } else {
            assert_eq!(planned(&applied), LEN - count * BLOCK, "{case}");
            assert_eq!(retired(&applied), LEN, "{case}");
        }
        // Give or take metadata: the csum items alone of 512 MiB of data
        // are 512 KiB.
        let retired = retired(&applied);
        assert!(
            (retired..=retired + 2 * MIB as u64).contains(&freed),
            "{case}"
        );
        let again = json(&fs, &["--apply"], 0);
        assert!(again.candidates().is_empty(), "{case}");
        // At 30%, ranges the plan didn't take may be confirmed again.
        let reread = if per_mille == 300 { MIB as u64 } else { 0 };
        assert!(
            bytes_read(&again) <= reread,
            "{case}; again read {}",
            bytes_read(&again)
        );
    }
}

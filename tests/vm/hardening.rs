//! Independent end-to-end oracles for P1 (bytes) and P2 (open attempts).
//! Fixed workloads/seeds make failures replayable; scheduling is intentionally
//! not fixed. No test accepts an idle apply run as evidence of safety.

mod support;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use crate::cli::{Stream, u64_of};
use crate::fixture::{BLOCK_USIZE, Btrfs, random_bytes, run};
use support::{Process, apply, assert_bytes, health, trace_command, violations};

#[test]
fn open_attempts_respect_scope_and_file_type() {
    let started = Instant::now();
    let fs = Btrfs::new();
    let scope = fs.mkdir("scope");
    let outside = fs.mkdir("outside");
    let excluded = fs.mkdir("scope/excluded");
    let data = random_bytes(0x502, 256 << 10);
    let mut protected = Vec::new();
    for name in ["scope/a", "scope/b", "outside/file", "scope/excluded/file"] {
        protected.push(fs.write(name, &data));
    }
    let fifo = fs.path("scope/fifo");
    run("mkfifo", &[fifo.to_str().unwrap()]);
    let char_device = fs.path("scope/char");
    run("mknod", &[char_device.to_str().unwrap(), "c", "1", "3"]);
    let block_device = fs.path("scope/block");
    // No driver: an accidental open fails, but must still be observed.
    run("mknod", &[block_device.to_str().unwrap(), "b", "240", "0"]);
    let socket = fs.path("scope/socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    symlink(&outside, fs.path("scope/link-dir")).unwrap();
    symlink(fs.path("outside/file"), fs.path("scope/link-file")).unwrap();
    symlink(&fifo, fs.path("scope/link-fifo")).unwrap();
    let bound_dir = fs.mkdir("scope/bound-dir");
    run(
        "mount",
        &[
            "--bind",
            outside.to_str().unwrap(),
            bound_dir.to_str().unwrap(),
        ],
    );
    let bound_file = fs.write("scope/bound-file", b"");
    run(
        "mount",
        &[
            "--bind",
            fs.path("outside/file").to_str().unwrap(),
            bound_file.to_str().unwrap(),
        ],
    );
    fs.sync();

    // Observe real forbidden attempts too: a FIFO opened RDWR cannot hang,
    // the dummy block driver and socket reject open, and bash still continues.
    let control_trace = fs.root().with_file_name("control.trace");
    let mut control = trace_command(&control_trace);
    control.args(["bash", "-c", "exec 3<>\"$1\"; exec 4<\"$2\"; exec 5<\"$3\"; exec 6<\"$4\"; exec 7<\"$5\"; exec 8>\"$6\"; exec 9<\"$7\"; exec 10<\"$8\"; exec 11</proc/self/fd/4; :", "control"])
        .args([&fifo, &char_device, &block_device, &socket, &fs.path("outside/file"), &fs.path("scope/a"), &fs.path("scope/link-file"), &bound_file]);
    let control_out = Process::start(control, fs.root(), "control").finish();
    assert_eq!(control_out.code(), 0, "{}", control_out.stderr);
    let forbidden = [&outside, &excluded, &bound_dir, &bound_file];
    let observed = violations(&control_trace, &scope, &forbidden);
    for path in [
        &fifo,
        &char_device,
        &block_device,
        &socket,
        &fs.path("outside/file"),
        &fs.path("scope/a"),
        &fs.path("scope/link-file"),
        &bound_file,
    ] {
        assert!(
            observed
                .iter()
                .any(|line| line.contains(path.to_str().unwrap())),
            "observer missed {}: {observed:#?}",
            path.display()
        );
    }
    assert!(
        observed
            .iter()
            .any(|line| line.contains("\"/proc/self/fd/4\"")),
        "observer missed a device reopened through procfs: {observed:#?}"
    );
    // Reopens of a pin by an empty path, which bash can't make.
    let reopen = |path: &PathBuf, annotation: &str| {
        let path = path.to_str().unwrap();
        format!(
            "7 openat2(3<{path}{annotation}>, \"\", {{flags=O_RDONLY|O_CLOEXEC|0x104000000, resolve=0}}, 24) = -1 ENXIO (No such device or address)"
        )
    };
    let reopened = [
        (reopen(&fifo, ""), true),
        (reopen(&char_device, "<char 1:3>"), true),
        (reopen(&block_device, "<block 240:0>"), true),
        (reopen(&fs.path("outside/file"), ""), true),
        (reopen(&fs.path("scope/a"), ""), false),
    ];
    let empty_trace = fs.root().with_file_name("empty.trace");
    for (line, forbidden_open) in reopened {
        fs::write(&empty_trace, &line).unwrap();
        let observed = violations(&empty_trace, &scope, &forbidden);
        assert_eq!(!observed.is_empty(), forbidden_open, "{line}");
    }
    // The control deliberately truncated a permitted file; restore the fixture.
    fs.write("scope/a", &data);
    fs.sync();
    let before = [support::state(&protected[2]), support::state(&protected[3])];

    let trace = fs.root().with_file_name("opens.trace");
    let mut command = trace_command(&trace);
    command
        .arg(env!("CARGO_BIN_EXE_clarified"))
        .args(["--apply", "--json", "--no-cache", "--exclude"])
        .arg(&excluded)
        .arg(&scope);
    let out = Process::start(command, fs.root(), "opens").finish();
    assert!(matches!(out.code(), 0 | 3), "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert!(u64_of(&stream.finished()["totals"]["deduped_bytes"]) > 0);
    let bad = violations(&trace, &scope, &forbidden);
    assert!(
        bad.is_empty(),
        "P2: forbidden open attempts:\n{}",
        bad.join("\n")
    );
    let calls = fs::read_to_string(&trace).unwrap();
    for call in ["openat(", "openat2(", "open_by_handle_at("] {
        assert!(calls.contains(call), "observer never saw {call}");
    }
    assert_eq!(
        before,
        [support::state(&protected[2]), support::state(&protected[3])],
        "out-of-scope metadata/layout changed"
    );
    for path in protected {
        assert_bytes(&path, &data, "open observer");
    }
    eprintln!("hardening open observer: {:?}", started.elapsed());
}

/// Each writer owns its names AND its byte model. No expected bytes are ever
/// read back from the filesystem, even after a reflink or rename.
struct Writer {
    dir: PathBuf,
    files: BTreeMap<String, Vec<u8>>,
    rng: u64,
}

impl Writer {
    fn next(&mut self) -> usize {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng as usize
    }

    fn step(&mut self, step: usize) {
        let names: Vec<_> = self.files.keys().cloned().collect();
        let name = &names[self.next() % names.len()];
        let path = self.dir.join(name);
        // Every seven-step block covers all operations; offsets, payloads,
        // lengths and selected files come from the writer's fixed seed.
        match step % 7 {
            0 => {
                let offset = self.next() % (128 << 10);
                let bytes = random_bytes(self.next() as u64, BLOCK_USIZE);
                let file = OpenOptions::new().write(true).open(&path).unwrap();
                file.write_all_at(&bytes, offset as u64).unwrap();
                let model = self.files.get_mut(name).unwrap();
                model.resize(model.len().max(offset + bytes.len()), 0);
                model[offset..offset + bytes.len()].copy_from_slice(&bytes);
            }
            1 => {
                let bytes = random_bytes(self.next() as u64, 257);
                OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap()
                    .write_all(&bytes)
                    .unwrap();
                self.files.get_mut(name).unwrap().extend(bytes);
            }
            2 => {
                let len = self.next() % (192 << 10);
                OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(len as u64)
                    .unwrap();
                self.files.get_mut(name).unwrap().resize(len, 0);
            }
            3 => {
                let offset = (self.next() % 32) * BLOCK_USIZE;
                let file = OpenOptions::new().write(true).open(&path).unwrap();
                rustix::fs::fallocate(
                    &file,
                    rustix::fs::FallocateFlags::PUNCH_HOLE | rustix::fs::FallocateFlags::KEEP_SIZE,
                    offset as u64,
                    BLOCK_USIZE as u64,
                )
                .unwrap();
                let model = self.files.get_mut(name).unwrap();
                let end = model.len().min(offset + BLOCK_USIZE);
                if offset < end {
                    model[offset..end].fill(0);
                }
            }
            4 => {
                let target =
                    &names[(names.iter().position(|n| n == name).unwrap() + 1) % names.len()];
                let source = File::open(&path).unwrap();
                let destination = File::create(self.dir.join(target)).unwrap();
                rustix::fs::ioctl_ficlone(&destination, &source).unwrap();
                self.files.insert(target.clone(), self.files[name].clone());
            }
            5 => {
                let renamed = format!("renamed-{step}");
                fs::rename(&path, self.dir.join(&renamed)).unwrap();
                let model = self.files.remove(name).unwrap();
                self.files.insert(renamed, model);
            }
            6 => {
                fs::remove_file(&path).unwrap();
                self.files.remove(name);
                let recreated = format!("created-{step}");
                let bytes = random_bytes(self.next() as u64, 128 << 10);
                fs::write(self.dir.join(&recreated), &bytes).unwrap();
                self.files.insert(recreated, bytes);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn concurrent_writers_preserve_their_models() {
    for seed in [0x1234_5678, 0xded0_beef, 0x5eed_f00d] {
        let started = Instant::now();
        let fs = Btrfs::new();
        let data = random_bytes(seed, 128 << 10);
        let scope = fs.mkdir("scope");
        let mut untouched = Vec::new();
        for n in 0..24 {
            untouched.push(fs.write(&format!("scope/stable-{n}"), &data));
        }
        let mut writers = Vec::new();
        for n in 0..3 {
            let dir = fs.mkdir(&format!("scope/writer-{n}"));
            let mut files = BTreeMap::new();
            for i in 0..8 {
                let name = format!("file-{i}");
                fs::write(dir.join(&name), &data).unwrap();
                files.insert(name, data.clone());
            }
            writers.push(Writer {
                dir,
                files,
                rng: seed + n + 1,
            });
        }
        fs.sync();
        let pause = fs.root().with_file_name("pause");
        fs::create_dir(&pause).unwrap();
        let mut command = apply(&scope);
        command.env("CLARIFIED_TEST_RESOLVED_PAUSE_DIR", &pause);
        let mut process = Process::start(command, fs.root(), "writers");
        process.wait_for(&pause.join("paused"));
        let barrier = Arc::new(Barrier::new(writers.len() + 1));
        let handles: Vec<_> = writers
            .into_iter()
            .map(|mut writer| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    for step in 0..140 {
                        writer.step(step);
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    writer
                })
            })
            .collect();
        fs::write(pause.join("go"), b"").unwrap();
        barrier.wait();
        // Keep scanning/applying for the whole workload, rather than letting
        // one fast run finish while most writer operations are still pending.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut outputs = vec![process.finish()];
        while handles.iter().any(|h| !h.is_finished()) {
            assert!(
                Instant::now() < deadline,
                "writers timed out: seed={seed:#x}"
            );
            outputs.push(Process::start(apply(&scope), fs.root(), "writers").finish());
        }
        let writers: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        // Check bytes before status assertions: a reporting failure must not
        // hide corruption. Include seed/path/first differing offset on failure.
        let context = format!("seed={seed:#x}");
        for writer in writers {
            let mut actual: Vec<_> = fs::read_dir(&writer.dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            actual.sort();
            assert_eq!(
                actual,
                writer.files.keys().cloned().collect::<Vec<_>>(),
                "{context}"
            );
            for (name, model) in writer.files {
                assert_bytes(&writer.dir.join(name), &model, &context);
            }
        }
        for path in untouched {
            assert_bytes(&path, &data, &context);
        }
        let mut deduped = 0;
        for out in &outputs {
            assert!(matches!(out.code(), 0 | 3), "{context}: {}", out.stderr);
            let stream = Stream::parse(out);
            deduped += u64_of(&stream.finished()["totals"]["deduped_bytes"]);
        }
        assert!(deduped > 0, "{context}: no dedupe exercised");
        health(&fs);
        eprintln!(
            "hardening writers {context}: {} apply runs, {:?}",
            outputs.len(),
            started.elapsed()
        );
    }
}

#[test]
fn space_exhaustion_preserves_content_and_obeys_errno_rules() {
    enospc_stops();
    edquot_skips();
}

fn enospc_stops() {
    let started = Instant::now();
    let fs = Btrfs::new();
    run(
        "btrfs",
        &["filesystem", "resize", "256M", fs.root().to_str().unwrap()],
    );
    let scope = fs.mkdir("scope");
    let data = random_bytes(0x000e_005c, 256 << 10);
    let files: Vec<_> = (0..8)
        .map(|n| fs.write(&format!("scope/file-{n}"), &data))
        .collect();
    let fill = fs.mkdir("fill");
    let mut filler = File::create(fill.join("data")).unwrap();
    let metadata = File::create(fill.join("metadata")).unwrap();
    fs.sync();
    let pause = fs.root().with_file_name("pause");
    fs::create_dir(&pause).unwrap();
    let mut command = apply(&scope);
    command.env("CLARIFIED_TEST_RESOLVED_PAUSE_DIR", &pause);
    let mut process = Process::start(command, fs.root(), "enospc");
    process.wait_for(&pause.join("paused"));

    let deadline = Instant::now() + Duration::from_secs(15);
    let block = random_bytes(0xf111, 1 << 20);
    let mut written = 0;
    let mut filler_hash = blake3::Hasher::new();
    let error = loop {
        assert!(Instant::now() < deadline, "data did not reach ENOSPC");
        match filler.write(&block) {
            Ok(n) => {
                assert!(n > 0);
                written += n;
                filler_hash.update(&block[..n]);
            }
            Err(e) => break e,
        }
    };
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC), "{error}");
    assert!(written > 0);
    // Fill a pre-created file's xattrs: file creation needs a larger metadata
    // reservation than dedupe, so stopping at a failed create is insufficient.
    // Each xattr consumes most of a leaf, without allocating a data extent.
    let value = vec![0x5a; 12 << 10];
    let mut metadata_leaves = 0;
    // Refill after commits so freed reservations cannot make apply succeed.
    for _ in 0..3 {
        let errno = loop {
            assert!(Instant::now() < deadline, "metadata did not reach ENOSPC");
            let name = format!("user.fill-{metadata_leaves}");
            match rustix::fs::fsetxattr(&metadata, &name, &value, rustix::fs::XattrFlags::empty()) {
                Ok(()) => metadata_leaves += 1,
                Err(e) => break e.raw_os_error(),
            }
        };
        assert_eq!(errno, libc::ENOSPC);
        fs.sync();
    }
    assert!(metadata_leaves > 0);
    drop(filler);
    drop(metadata);
    fs.sync();
    fs::write(pause.join("go"), b"").unwrap();
    let out = process.finish();
    for path in files {
        assert_bytes(&path, &data, "ENOSPC");
    }
    assert_eq!(
        blake3::hash(&fs::read(fill.join("data")).unwrap()),
        filler_hash.finalize(),
        "P1: out-of-scope filler changed"
    );
    assert_bytes(&fill.join("metadata"), b"", "ENOSPC");
    let stream = Stream::parse(&out);
    let actions: Vec<_> = stream
        .operations()
        .into_iter()
        .flat_map(|op| op["actions"].as_array().unwrap())
        .collect();
    let failed = actions
        .iter()
        .position(|a| a["errno"] == libc::ENOSPC)
        .unwrap_or_else(|| panic!("no apply ENOSPC: {}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(out.code(), 1, "{}", out.stderr);
    assert_eq!(actions[failed]["outcome"], "error");
    assert_eq!(actions[failed]["reason"], "no_space");
    assert!(
        failed + 1 < actions.len(),
        "no later group to test stopping"
    );
    assert!(
        actions[failed + 1..]
            .iter()
            .all(|a| a["outcome"] == "skipped"),
        "apply continued after ENOSPC: {actions:?}"
    );
    assert_eq!(stream.finished()["completion"], "fatal_error");
    assert!(
        stream
            .diagnostics()
            .iter()
            .any(|d| d["reason"] == "run_stopped" && d["errno"] == libc::ENOSPC)
    );
    health(&fs);
    eprintln!(
        "hardening ENOSPC: {written} data bytes, {metadata_leaves} metadata leaves, {:?}",
        started.elapsed()
    );
}

fn edquot_skips() {
    let started = Instant::now();
    let fs = Btrfs::new();
    let scope = fs.subvolume("quota");
    let data = random_bytes(0x000e_d007, 256 << 10);
    let files: Vec<_> = (0..4)
        .map(|n| fs.write(&format!("quota/file-{n}"), &data))
        .collect();
    fs.sync();
    let pause = fs.root().with_file_name("pause");
    fs::create_dir(&pause).unwrap();
    let mut command = apply(&scope);
    command.env("CLARIFIED_TEST_RESOLVED_PAUSE_DIR", &pause);
    let mut process = Process::start(command, fs.root(), "edquot");
    process.wait_for(&pause.join("paused"));
    run("btrfs", &["quota", "enable", fs.root().to_str().unwrap()]);
    run(
        "btrfs",
        &["quota", "rescan", "-w", fs.root().to_str().unwrap()],
    );
    run(
        "btrfs",
        &["qgroup", "limit", "4096", scope.to_str().unwrap()],
    );
    fs.sync();
    fs::write(pause.join("go"), b"").unwrap();
    let out = process.finish();
    for path in files {
        assert_bytes(&path, &data, "EDQUOT");
    }
    assert_eq!(out.code(), 3, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert!(
        stream.operations().len() >= 2,
        "EDQUOT must let later groups run"
    );
    for op in stream.operations() {
        for action in op["actions"].as_array().unwrap() {
            assert_eq!(action["outcome"], "error", "{op}");
            assert_eq!(action["reason"], "quota", "{op}");
            assert_eq!(action["errno"], libc::EDQUOT, "{op}");
        }
    }
    assert_eq!(stream.finished()["completion"], "completed");
    assert!(
        stream
            .diagnostics()
            .iter()
            .all(|d| d["reason"] != "run_stopped")
    );
    health(&fs);
    eprintln!("hardening EDQUOT: {:?}", started.elapsed());
}

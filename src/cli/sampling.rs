//! The extent matcher's sampling policy for a run (docs/design.md
//! "Sampling policy and memory"). The first run that samples a filesystem chooses the
//! modulus M from a memory budget and the filesystem's used space, and the
//! cache pins it: later runs keep it, so that the sample (and so the plan,
//! P5) doesn't drift. A run whose budget can no longer hold the pinned M
//! (a cgroup limit lowered, say) re-pins the coarser M its budget fits,
//! with a notice; convergence then restarts once. A larger budget never
//! refines a pinned M.

use std::os::fd::BorrowedFd;

use clarified::events::{BudgetSource, MemoryBudget};
use clarified::extent::{BYTES_PER_ENTRY, IndexBudget, SamplingPolicy};

/// The memory budget is this fraction of the memory the process may use
/// (physical memory, or its cgroup's limit if lower)...
const BUDGET_DIVISOR: u64 = 4;
/// ...within these bounds.
const MIN_BUDGET: u64 = 256 << 20;
const MAX_BUDGET: u64 = 16 << 30;

/// The policy and index size of one run.
#[derive(Clone, Copy, Debug)]
pub struct Sampling {
    pub policy: SamplingPolicy,
    /// Index entries the budget holds.
    pub max_entries: usize,
    /// The policy came from the cache (else it was chosen now).
    pub pinned: bool,
    /// The cache pinned this finer modulus, which the budget no longer
    /// holds: `policy` replaces it.
    pub repinned_from: Option<u64>,
    pub budget: MemoryBudget,
}

/// The policy `pinned` in the cache, else one chosen for the filesystem of
/// `fs_fd` (sector size `sector`) from the memory budget; a pinned one is
/// replaced by a coarser one if the budget no longer holds it. `Err` (a
/// message) if the budget can't hold an index at all.
pub fn choose(
    pinned: Option<SamplingPolicy>,
    fs_fd: BorrowedFd<'_>,
    sector: u32,
) -> Result<Sampling, String> {
    let budget = budget();
    let bytes = usize::try_from(budget.bytes).unwrap_or(usize::MAX);
    // Size the sample for every block in use on the filesystem, not just
    // this run's scope: the policy is pinned for the filesystem, and a
    // later run may cover all of it.
    let used = sys_used_bytes(fs_fd).unwrap_or(0);
    let blocks = (used / u64::from(sector)).max(1);
    let fits = IndexBudget::new(blocks, bytes).map_err(|e| e.to_string())?;
    let chosen = |repinned_from| Sampling {
        policy: fits.policy,
        max_entries: fits.max_entries,
        pinned: false,
        repinned_from,
        budget,
    };
    Ok(match pinned {
        None => chosen(None),
        Some(policy) if policy.modulus() < fits.policy.modulus() => chosen(Some(policy.modulus())),
        Some(policy) => Sampling {
            policy,
            max_entries: bytes / BYTES_PER_ENTRY,
            pinned: true,
            repinned_from: None,
            budget,
        },
    })
}

/// Bytes the index may use: a quarter of the memory the process may use,
/// within bounds.
fn budget() -> MemoryBudget {
    #[cfg(feature = "vm-tests")]
    if let Some(bytes) = std::env::var_os("CLARIFIED_TEST_INDEX_BYTES") {
        let bytes = bytes
            .to_str()
            .and_then(|b| b.parse().ok())
            .expect("a byte count");
        return MemoryBudget {
            bytes,
            source: BudgetSource::Cgroup,
        };
    }
    let total = mem_total().unwrap_or(0);
    let (usable, source) = match cgroup_limit() {
        Some(limit) if limit < total => (limit, BudgetSource::Cgroup),
        _ => (total, BudgetSource::Ram),
    };
    let quarter = usable / BUDGET_DIVISOR;
    let bytes = quarter.clamp(MIN_BUDGET, MAX_BUDGET);
    MemoryBudget {
        bytes,
        source: if bytes == quarter {
            source
        } else {
            BudgetSource::Bound
        },
    }
}

/// Physical memory, in bytes (`sysinfo(2)`: no file to open).
fn mem_total() -> Option<u64> {
    // SAFETY: an all-zero sysinfo is valid; sysinfo writes only into it.
    let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
    // SAFETY: info is the struct sysinfo takes.
    if unsafe { libc::sysinfo(&mut info) } != 0 {
        return None;
    }
    // c_ulong: this tool runs where that is 64 bits (btrfs's ioctl structs
    // are size-asserted for it).
    info.totalram.checked_mul(u64::from(info.mem_unit))
}

/// The lowest `memory.max` of this process's cgroup (v2) and its
/// ancestors, if any is set: a container's memory, which `sysinfo` doesn't
/// see. Read from `/proc/self/cgroup` and the cgroup2 mount at
/// `/sys/fs/cgroup`; anything unexpected means no limit known.
fn cgroup_limit() -> Option<u64> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = own.lines().find_map(|l| l.strip_prefix("0::"))?;
    let mut dir = std::path::PathBuf::from("/sys/fs/cgroup");
    if rustix::fs::statfs(&dir).ok()?.f_type as u64 != CGROUP2_SUPER_MAGIC {
        return None;
    }
    let mut lowest: Option<u64> = None;
    for part in path
        .split('/')
        .filter(|p| !p.is_empty() && *p != "." && *p != "..")
    {
        dir.push(part);
        let Ok(max) = std::fs::read_to_string(dir.join("memory.max")) else {
            continue;
        };
        if let Ok(bytes) = max.trim().parse::<u64>() {
            lowest = Some(lowest.map_or(bytes, |l| l.min(bytes)));
        }
    }
    lowest
}

/// `CGROUP2_SUPER_MAGIC` (include/uapi/linux/magic.h).
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

/// Bytes in use on the filesystem (data and metadata, all copies).
fn sys_used_bytes(fd: BorrowedFd<'_>) -> Option<u64> {
    let stat = rustix::fs::fstatfs(fd).ok()?;
    let used = (stat.f_blocks as u64).saturating_sub(stat.f_bfree as u64);
    used.checked_mul(stat.f_bsize as u64)
}

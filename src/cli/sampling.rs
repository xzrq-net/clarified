//! The extent matcher's sampling policy for a run (docs/design.md
//! "Nominate": Policy). The first run that samples a filesystem chooses the
//! modulus M from a memory budget and the filesystem's used space, and the
//! cache pins it: later runs keep it, whatever memory they have then, so
//! that the sample (and so the plan, P5) doesn't drift. Each run sizes the
//! index from its own budget; if that can't hold the pinned policy, the
//! run reports incomplete coverage rather than choosing again.

use std::os::fd::BorrowedFd;

use clarified::extent::{BYTES_PER_ENTRY, IndexBudget, SamplingPolicy};

/// The memory budget is this fraction of physical memory...
const BUDGET_DIVISOR: u64 = 8;
/// ...within these bounds.
const MIN_BUDGET: u64 = 256 << 20;
const MAX_BUDGET: u64 = 8 << 30;

/// The policy and index size of one run.
#[derive(Clone, Copy, Debug)]
pub struct Sampling {
    pub policy: SamplingPolicy,
    /// Index entries the budget holds.
    pub max_entries: usize,
    /// The policy came from the cache (else it was chosen now).
    pub pinned: bool,
}

/// The policy `pinned` in the cache, else one chosen for the filesystem of
/// `fs_fd` (sector size `sector`) from this machine's memory. `Err` (a
/// message) if the budget can't hold an index at all.
pub fn choose(
    pinned: Option<SamplingPolicy>,
    fs_fd: BorrowedFd<'_>,
    sector: u32,
) -> Result<Sampling, String> {
    let budget = usize::try_from(budget()).unwrap_or(usize::MAX);
    if let Some(policy) = pinned {
        let max_entries = budget / BYTES_PER_ENTRY;
        if max_entries < 2 {
            return Err(format!("a {budget}-byte memory budget holds no index"));
        }
        return Ok(Sampling {
            policy,
            max_entries,
            pinned: true,
        });
    }
    // Size the sample for every block in use on the filesystem, not just
    // this run's scope: the policy is pinned for the filesystem, and a
    // later run may cover all of it.
    let used = sys_used_bytes(fs_fd).unwrap_or(0);
    let blocks = (used / u64::from(sector)).max(1);
    let chosen = IndexBudget::new(blocks, budget).map_err(|e| e.to_string())?;
    Ok(Sampling {
        policy: chosen.policy,
        max_entries: chosen.max_entries,
        pinned: false,
    })
}

/// Bytes the index may use: an eighth of physical memory, within bounds.
fn budget() -> u64 {
    #[cfg(feature = "vm-tests")]
    if let Some(bytes) = std::env::var_os("CLARIFIED_TEST_INDEX_BYTES") {
        return bytes
            .to_str()
            .and_then(|b| b.parse().ok())
            .expect("a byte count");
    }
    let total = mem_total().unwrap_or(0);
    (total / BUDGET_DIVISOR).clamp(MIN_BUDGET, MAX_BUDGET)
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

/// Bytes in use on the filesystem (data and metadata, all copies).
fn sys_used_bytes(fd: BorrowedFd<'_>) -> Option<u64> {
    let stat = rustix::fs::fstatfs(fd).ok()?;
    let used = (stat.f_blocks as u64).saturating_sub(stat.f_bfree as u64);
    used.checked_mul(stat.f_bsize as u64)
}

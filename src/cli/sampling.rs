//! The memory partial matching may use (docs/design.md "Sampling policy and
//! memory").

use std::path::Path;

use clarified::events::{BudgetSource, MemoryBudget};

/// The memory budget is this fraction of the memory the process may use
/// (physical memory, or its cgroup's limit if lower)...
const BUDGET_DIVISOR: u64 = 4;
/// ...but at most this.
const MAX_BUDGET: u64 = 16 << 30;

/// Bytes the index may use: a quarter of the memory the process may use, up
/// to [`MAX_BUDGET`]. There is no minimum: a small limit is real, and one too
/// small for any index turns partial matching off.
pub fn budget() -> MemoryBudget {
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
    let bytes = quarter.min(MAX_BUDGET);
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
///
/// The mount's root counts too: in a cgroup namespace it is the container's
/// own cgroup, with its limit, and `/proc/self/cgroup` says `0::/`. (The
/// host's root cgroup has no `memory.max`.)
fn cgroup_limit() -> Option<u64> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = own.lines().find_map(|l| l.strip_prefix("0::"))?;
    let mount = Path::new("/sys/fs/cgroup");
    if rustix::fs::statfs(mount).ok()?.f_type as u64 != CGROUP2_SUPER_MAGIC {
        return None;
    }
    lowest_limit(mount, path)
}

/// The lowest `memory.max` in `mount` and the directories down to `path`
/// below it. A file that is missing or says `max` sets no limit.
fn lowest_limit(mount: &Path, path: &str) -> Option<u64> {
    let mut dir = mount.to_path_buf();
    let mut dirs = vec![dir.clone()];
    for part in path
        .split('/')
        .filter(|p| !p.is_empty() && *p != "." && *p != "..")
    {
        dir.push(part);
        dirs.push(dir.clone());
    }
    dirs.iter()
        .filter_map(|dir| std::fs::read_to_string(dir.join("memory.max")).ok())
        .filter_map(|max| max.trim().parse().ok())
        .min()
}

/// `CGROUP2_SUPER_MAGIC` (include/uapi/linux/magic.h).
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lowest_memory_limit_counts_from_the_mount_root_down() {
        let mount = std::env::temp_dir().join(format!("clarified-cgroup-{}", std::process::id()));
        std::fs::create_dir_all(mount.join("a/b")).unwrap();
        let set = |dir: &str, max: &str| {
            std::fs::write(mount.join(dir).join("memory.max"), max).unwrap();
        };
        let limit = |path| lowest_limit(&mount, path);
        assert_eq!(limit("/a/b"), None);
        set("a", "max\n");
        set("a/b", "3000\n");
        assert_eq!(
            (limit("/"), limit("/a"), limit("/a/b")),
            (None, None, Some(3000))
        );
        set("", "2000\n");
        assert_eq!((limit("/"), limit("/a/b")), (Some(2000), Some(2000)));
        std::fs::remove_dir_all(&mount).unwrap();
    }
}

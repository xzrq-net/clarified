use super::ReasonCode;

/// Round using integers even at u64::MAX. A rounding carry promotes the unit
/// (1048575 bytes is 1 MiB, not 1024 KiB); insignificant .0 is omitted.
pub fn bytes(value: u64) -> String {
    format_bytes(value, |value, unit| (value + unit / 2) / unit)
}

/// Rounding a lower bound upward would claim more than was observed.
pub(super) fn lower_bound_bytes(value: u64) -> String {
    format_bytes(value, |value, unit| value / unit)
}

/// And an upper bound rounded downward, less than there may be.
pub(super) fn upper_bound_bytes(value: u64) -> String {
    format_bytes(value, u128::div_ceil)
}

fn format_bytes(value: u64, divide: fn(u128, u128) -> u128) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if value < 1024 {
        return format!("{value} B");
    }
    let value = u128::from(value);
    let mut unit = 1_u128;
    let mut index = 0;
    while index < UNITS.len() - 1 && value >= unit * 1024 {
        unit *= 1024;
        index += 1;
    }
    let mut tenths = divide(value * 10, unit);
    if tenths >= 10240 && index < UNITS.len() - 1 {
        unit *= 1024;
        index += 1;
        tenths = divide(value * 10, unit);
    }
    let suffix = UNITS[index];
    if tenths.is_multiple_of(10) {
        format!("{} {suffix}", tenths / 10)
    } else {
        format!("{}.{} {suffix}", tenths / 10, tenths % 10)
    }
}

pub(super) fn count(n: u64, singular: &str, plural: &str) -> String {
    format!("{n} {}", if n == 1 { singular } else { plural })
}

pub(super) fn reason(code: ReasonCode) -> String {
    use ReasonCode::*;
    let text = match code {
        ReadonlyMount => "read-only mount",
        Unprivileged => "unprivileged mode",
        VerificationIncomplete => "verification incomplete",
        MayHaveMoved => {
            "a balance or the like may have moved extents, which would look as if they were freed"
        }
        Quota => "quota limit reached",
        IoError => "I/O error",
        RepeatsCapped => "partial matching skipped content that files repeat",
        MemoryLimit => "partial matching was short of memory",
        WorkLimit => "partial matching reached its work limit",
        ClassSizeLimit => "some pairings in large sets of copies were skipped",
        CensusUnknown => "what else uses the data could not all be listed",
        TooDeep => "directory depth exceeded the file descriptor budget",
        Different => "kernel comparison found different data",
        Changed => "files changed during the run",
        GroupStopped => "group stopped before completion",
        CacheCorrupt => "cache is corrupt",
        CacheVersion => "cache from another version of clarified",
        CacheLocked => "cache in use by another clarified run",
        CacheLocation => "no cache location: HOME is not an absolute path",
        NotWritable => "not writable by this user",
        Amplified => "data far larger than its disk footprint",
        AllocationChanged => "extent freed or reused",
        RunStopped => "run stopped before this group",
        NotAttempted => "nothing redirected",
        Nocow => "NOCOW",
        OtherOwnerDenied => "other users' entries closed to you (expected without root)",
        SourceOnly => "also used by files that can't be changed",
        Preallocated => "also used as preallocated space",
        ReferencedElsewhere => "also used by other files",
        NoSource => "part of each has no usable copy elsewhere",
        CopyCost => "writing the part without a copy anew would cost more than it frees",
        CopyRounds => "copying stopped at its limit of rounds",
        CopyNoRoom => "too little free space to go on copying",
        CopyUnsettled => {
            "the filesystem's state (quotas, a balance, how data is stored) rules out copying"
        }
        CopyUnconfirmed => "earlier copies haven't freed enough space to go on copying",
        CopyStored => "btrfs stored the copy in more pieces than planned",
        CopyNoChecksums => "new files have no checksums, so copies can't be shared",
        UnfitSource => {
            "a copy elsewhere is partly preallocated, was written during the scan, or is in an extent of which a file would use less than half"
        }
        Metadata => "each snapshot would need metadata of its own, as much as is freed or more",
        Fragmentation => "sharing would fragment a file too much",
        AlreadyShared => "already shared",
        Shared => {
            "shares data with other files, so it can't be told without root what deduping would free"
        }
        NoDestination => {
            "none can be changed (immutable, preallocated or already sharing data, say)"
        }
        Inline => "inline data",
        UnknownOwner => "owner unknown (not mapped by an idmapped mount or user namespace)",
        _ => return code.as_str().replace('_', " "),
    };
    text.to_owned()
}

pub(super) fn reasons<'a>(codes: impl IntoIterator<Item = &'a ReasonCode>) -> String {
    codes
        .into_iter()
        .map(|code| reason(*code))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `n` skips for one reason, in words: "2 symlinks".
pub fn skipped(code: ReasonCode, n: u64) -> String {
    use ReasonCode::*;
    match code {
        Symlink => count(n, "symlink", "symlinks"),
        Nocow => count(n, "NOCOW file", "NOCOW files"),
        NestedRoot => count(n, "PATH inside another", "PATHs inside others"),
        SpecialFile => count(n, "FIFO, socket or device", "FIFOs, sockets or devices"),
        MountPoint => count(n, "mount point", "mount points"),
        Excluded => count(n, "excluded path", "excluded paths"),
        Vanished => count(n, "vanished path", "vanished paths"),
        Changed => count(n, "file in use", "files in use"),
        AllocationChanged => count(n, "extent in use", "extents in use"),
        OtherOwnerDenied => count(
            n,
            "entry closed to you (another user's)",
            "entries closed to you (other users')",
        ),
        _ => format!("{} ({})", count(n, "entry", "entries"), reason(code)),
    }
}

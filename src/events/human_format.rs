use super::ReasonCode;

/// Round using integers even at u64::MAX. A rounding carry promotes the unit
/// (1048575 bytes is 1 MiB, not 1024 KiB); insignificant .0 is omitted.
pub fn bytes(value: u64) -> String {
    format_bytes(value, false)
}

/// Rounding a lower bound upward would claim more than was observed.
pub(super) fn lower_bound_bytes(value: u64) -> String {
    format_bytes(value, true)
}

fn format_bytes(value: u64, downward: bool) -> String {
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
    let mut tenths = (value * 10 + if downward { 0 } else { unit / 2 }) / unit;
    if tenths >= 10240 && index < UNITS.len() - 1 {
        unit *= 1024;
        index += 1;
        tenths = (value * 10 + unit / 2) / unit;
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
        BucketCapped => "partial matching skipped very common content",
        MemoryLimit => "partial matching was short of memory",
        WorkLimit => "partial matching reached its work limit",
        ClassSizeLimit => "some pairings in large sets of copies were skipped",
        CensusUnknown => "references to the data could not all be listed",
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
        Replaced => "replaced by another file",
        OwnerChanged => "owner changed",
        Remapped => "extent mapping changed",
        AllocationChanged => "allocation freed or reused",
        CensusChanged => "new references to the allocation",
        RunStopped => "run stopped before this group",
        NotAttempted => "nothing remapped",
        Nocow => "NOCOW",
        OtherOwnerDenied => "other users' entries closed to you (expected without root)",
        SourceOnly => "also referenced by source-only files",
        Preallocated => "also referenced as preallocated space",
        ReferencedElsewhere => "also referenced outside the candidates",
        NoSource => "part of each has no usable copy elsewhere",
        CopyCost => "copying the part without a copy would cost more than it frees",
        CopyRounds => "copying stopped at its limit of rounds",
        CopyNoRoom => "too little free space to go on copying",
        CopyUnsettled => {
            "the filesystem's state (quotas, a balance, how data is stored) rules out copying"
        }
        CopyUnconfirmed => "earlier copies haven't freed enough space to go on copying",
        CopyStored => "btrfs stored the copy in more pieces than planned",
        CopyNoChecksums => "new files have no checksums, so copies can't be shared",
        UnfitSource => {
            "a copy elsewhere is partly preallocated, was written during the scan, or is in an allocation of which a file would use less than half"
        }
        Metadata => "redirecting each snapshot would take as much metadata as it frees, or more",
        Fragmentation => "sharing would fragment a file too much",
        AlreadyShared => "already shared",
        Shared => {
            "shares data with other files, so unprivileged mode can't tell what deduping would free"
        }
        NoDestination => "no copy may be a destination (source-only, shared or preallocated)",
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
        Fifo => count(n, "FIFO", "FIFOs"),
        Socket => count(n, "socket", "sockets"),
        CharDevice => count(n, "character device", "character devices"),
        BlockDevice => count(n, "block device", "block devices"),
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

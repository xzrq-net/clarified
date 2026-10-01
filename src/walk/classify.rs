//! Roles and the reasons that limit them (docs/design.md "Walk",
//! Classification). Pure: the walker observes reasons; this decides.

/// What a file may take part in, from least to most permissive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Neither read nor modified by dedupe.
    Neither,
    /// Its data may be shared into other files; it is never modified.
    SourceOnly,
    /// May also be a dedupe destination.
    SourceAndDestination,
}

/// An observed fact that limits a file's role. The codes are stable: they
/// appear in the event stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Reason {
    /// Under `--exclude`, or the excluded file itself.
    Excluded,
    /// An active swapfile (listed in /proc/swaps).
    Swapfile,
    /// One of this tool's own cache or lock files, held by the run.
    Cache,
    /// `FS_NOCOW_FL`: sharing would make its in-place writes COW. Also implies
    /// `NODATASUM`, which pairing must match.
    Nocow,
    /// Could not be opened for reading (permissions, a write lease, ...).
    Unreadable,
    /// A check needed to classify it failed; a diagnostic says which.
    Unclassified,
    Immutable,
    AppendOnly,
    Verity,
    /// In a read-only subvolume, e.g. a `-r` snapshot. FIDEDUPERANGE would
    /// not refuse it (fs/btrfs/reflink.c:848).
    ReadonlySubvolume,
    /// Reached through a read-only mount (FIDEDUPERANGE fails with `EROFS`).
    ReadonlyMount,
    /// At or under the root of a read-only mount of this filesystem
    /// elsewhere in this mount namespace (see `walk::ReadonlyMounts`), or
    /// anywhere if one couldn't be located. FIDEDUPERANGE would not refuse
    /// it through the walk's writable mount. `--modify-readonly` waives it.
    ReadonlyMountElsewhere,
    /// Unprivileged mode: neither owned by nor writable for the user
    /// (`may_dedupe_file`, fs/remap_range.c:416).
    NotWritable,
    /// Owned by the overflow uid (`/proc/sys/kernel/overflowuid`), which is
    /// what statx reports for an owner the mount's idmapping or the
    /// caller's user namespace doesn't map (`from_kuid_munged`). Files of
    /// different real owners would look alike, so the file takes no part
    /// (P6), even under `--cross-owner`. Files really owned by that uid
    /// (`nobody`) are left out too.
    UnknownOwner,
}

impl Reason {
    const ALL: [Reason; 14] = [
        Reason::Excluded,
        Reason::Swapfile,
        Reason::Cache,
        Reason::Nocow,
        Reason::Unreadable,
        Reason::Unclassified,
        Reason::Immutable,
        Reason::AppendOnly,
        Reason::Verity,
        Reason::ReadonlySubvolume,
        Reason::ReadonlyMount,
        Reason::ReadonlyMountElsewhere,
        Reason::NotWritable,
        Reason::UnknownOwner,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Reason::Excluded => "excluded",
            Reason::Swapfile => "swapfile",
            Reason::Cache => "cache_file",
            Reason::Nocow => "nocow",
            Reason::Unreadable => "unreadable",
            Reason::Unclassified => "unclassified",
            Reason::Immutable => "immutable",
            Reason::AppendOnly => "append_only",
            Reason::Verity => "verity",
            Reason::ReadonlySubvolume => "readonly_subvolume",
            Reason::ReadonlyMount => "readonly_mount",
            Reason::ReadonlyMountElsewhere => "readonly_mount_elsewhere",
            Reason::NotWritable => "not_writable",
            Reason::UnknownOwner => "unknown_owner",
        }
    }

    /// The most permissive role a file with this reason can have, after
    /// `policy`'s opt-ins.
    pub fn limit(self, policy: Policy) -> Role {
        match self {
            Reason::Nocow if policy.include_nocow => Role::SourceAndDestination,
            Reason::ReadonlySubvolume | Reason::ReadonlyMountElsewhere
                if policy.modify_readonly =>
            {
                Role::SourceAndDestination
            }
            Reason::Excluded
            | Reason::Swapfile
            | Reason::Cache
            | Reason::Nocow
            | Reason::Unreadable
            | Reason::Unclassified
            | Reason::UnknownOwner => Role::Neither,
            Reason::Immutable
            | Reason::AppendOnly
            | Reason::Verity
            | Reason::ReadonlySubvolume
            | Reason::ReadonlyMount
            | Reason::ReadonlyMountElsewhere
            | Reason::NotWritable => Role::SourceOnly,
        }
    }
}

/// A set of [`Reason`]s.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Reasons(u16);

impl Reasons {
    pub fn insert(&mut self, reason: Reason) {
        self.0 |= 1 << reason as u8;
    }

    pub fn contains(self, reason: Reason) -> bool {
        self.0 & (1 << reason as u8) != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = Reason> {
        Reason::ALL.into_iter().filter(move |&r| self.contains(r))
    }

    /// The role these reasons leave a file under `policy`: the most
    /// restrictive limit among them.
    pub fn role(self, policy: Policy) -> Role {
        self.iter()
            .map(|reason| reason.limit(policy))
            .min()
            .unwrap_or(Role::SourceAndDestination)
    }
}

impl std::fmt::Debug for Reasons {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set()
            .entries(self.iter().map(Reason::code))
            .finish()
    }
}

impl FromIterator<Reason> for Reasons {
    fn from_iter<I: IntoIterator<Item = Reason>>(iter: I) -> Self {
        let mut reasons = Reasons::default();
        for reason in iter {
            reasons.insert(reason);
        }
        reasons
    }
}

/// The user's opt-ins that widen roles (`--include-nocow`,
/// `--modify-readonly`). Pair-level opt-ins (`--cross-owner`) are not here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub include_nocow: bool,
    pub modify_readonly: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_unique_and_bits_fit() {
        let codes: std::collections::HashSet<_> = Reason::ALL.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), Reason::ALL.len());
        assert!(Reason::ALL.len() <= 16);
        for (i, reason) in Reason::ALL.iter().enumerate() {
            assert_eq!(*reason as usize, i, "ALL must list reasons in order");
        }
    }

    #[test]
    fn role_is_the_most_restrictive_limit() {
        let strict = Policy::default();
        let none = Reasons::default();
        assert_eq!(none.role(strict), Role::SourceAndDestination);

        let ro: Reasons = [Reason::ReadonlySubvolume, Reason::Immutable]
            .into_iter()
            .collect();
        assert_eq!(ro.role(strict), Role::SourceOnly);

        let nocow_ro: Reasons = [Reason::Nocow, Reason::ReadonlyMount].into_iter().collect();
        assert_eq!(nocow_ro.role(strict), Role::Neither);
        assert_eq!(
            nocow_ro.iter().collect::<Vec<_>>(),
            [Reason::Nocow, Reason::ReadonlyMount]
        );
    }

    #[test]
    fn opt_ins_waive_only_their_reason() {
        let both = Policy {
            include_nocow: true,
            modify_readonly: true,
        };
        let nocow: Reasons = [Reason::Nocow].into_iter().collect();
        assert_eq!(nocow.role(both), Role::SourceAndDestination);
        let ro_subvol: Reasons = [Reason::ReadonlySubvolume].into_iter().collect();
        assert_eq!(ro_subvol.role(both), Role::SourceAndDestination);

        // --modify-readonly covers subvolumes, not mounts or other owners.
        for reason in [
            Reason::ReadonlyMount,
            Reason::NotWritable,
            Reason::Immutable,
        ] {
            let reasons: Reasons = [Reason::ReadonlySubvolume, reason].into_iter().collect();
            assert_eq!(reasons.role(both), Role::SourceOnly, "{reason:?}");
        }
        // A swapfile stays out even with --include-nocow (swapfiles are NOCOW).
        let swap: Reasons = [Reason::Nocow, Reason::Swapfile].into_iter().collect();
        assert_eq!(swap.role(both), Role::Neither);
    }
}

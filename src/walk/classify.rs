//! Roles and the reasons that limit them (docs/design.md "Admission",
//! Classification). Pure: others find out the [`Facts`] of a file, from its
//! inode item or by looking at it; this decides.

use std::collections::HashSet;

use rustix::fs::{IFlags, StatxAttributes};

use super::InodeKey;
use crate::sys::{InodeItem, Stat, uapi};

/// What a file may take part in. One that may do neither has no role, and is
/// left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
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
    /// `FS_NOCOW_FL`: sharing would make its in-place writes COW. Also implies
    /// `NODATASUM`, which pairing must match.
    Nocow,
    /// The user may not read it.
    Unreadable,
    /// Reading its inode flags failed.
    Unclassified,
    Immutable,
    AppendOnly,
    Verity,
    /// In a read-only subvolume, e.g. a `-r` snapshot. FIDEDUPERANGE would
    /// not refuse it (fs/btrfs/reflink.c:848).
    ReadonlySubvolume,
    /// Reached through a read-only mount (FIDEDUPERANGE fails with `EROFS`).
    ReadonlyMount,
    /// Unprivileged mode: neither owned by nor writable for the user
    /// (`may_dedupe_file`, fs/remap_range.c:416).
    NotWritable,
    /// On an ID-mapped mount, or in a user namespace that doesn't map every
    /// uid: owned by the overflow uid (`/proc/sys/kernel/overflowuid`), which
    /// is what statx reports for an owner that isn't mapped
    /// (`from_kuid_munged`). Files of different real owners would look alike,
    /// so the file takes no part (P6), even under `--cross-owner`. Elsewhere
    /// that uid is an owner like any other (`nobody`).
    UnknownOwner,
}

impl Reason {
    const ALL: [Reason; 12] = [
        Reason::Excluded,
        Reason::Swapfile,
        Reason::Nocow,
        Reason::Unreadable,
        Reason::Unclassified,
        Reason::Immutable,
        Reason::AppendOnly,
        Reason::Verity,
        Reason::ReadonlySubvolume,
        Reason::ReadonlyMount,
        Reason::NotWritable,
        Reason::UnknownOwner,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Reason::Excluded => "excluded",
            Reason::Swapfile => "swapfile",
            Reason::Nocow => "nocow",
            Reason::Unreadable => "unreadable",
            Reason::Unclassified => "unclassified",
            Reason::Immutable => "immutable",
            Reason::AppendOnly => "append_only",
            Reason::Verity => "verity",
            Reason::ReadonlySubvolume => "readonly_subvolume",
            Reason::ReadonlyMount => "readonly_mount",
            Reason::NotWritable => "not_writable",
            Reason::UnknownOwner => "unknown_owner",
        }
    }

    /// The most permissive role a file with this reason can have, after
    /// `policy`'s opt-ins; `None` if it takes no part.
    pub fn limit(self, policy: Policy) -> Option<Role> {
        match self {
            Reason::Nocow if policy.include_nocow => Some(Role::SourceAndDestination),
            Reason::ReadonlySubvolume if policy.modify_readonly => Some(Role::SourceAndDestination),
            Reason::Excluded
            | Reason::Swapfile
            | Reason::Nocow
            | Reason::Unreadable
            | Reason::Unclassified
            | Reason::UnknownOwner => None,
            Reason::Immutable
            | Reason::AppendOnly
            | Reason::Verity
            | Reason::ReadonlySubvolume
            | Reason::ReadonlyMount
            | Reason::NotWritable => Some(Role::SourceOnly),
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
    pub fn role(self, policy: Policy) -> Option<Role> {
        self.iter()
            .map(|reason| reason.limit(policy))
            .min()
            .unwrap_or(Some(Role::SourceAndDestination))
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

/// What an inode says of itself that bears on its role.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attributes {
    pub immutable: bool,
    pub append_only: bool,
    pub verity: bool,
    pub nocow: bool,
}

impl Attributes {
    pub fn of_item(inode: &InodeItem) -> Attributes {
        Attributes {
            immutable: inode.has(uapi::BTRFS_INODE_IMMUTABLE),
            append_only: inode.has(uapi::BTRFS_INODE_APPEND),
            verity: inode.has(uapi::BTRFS_INODE_RO_VERITY),
            nocow: inode.has(uapi::BTRFS_INODE_NODATACOW),
        }
    }

    /// Without `flags` ([`crate::sys::inode_flags`]), which take an open file,
    /// NOCOW isn't known: neither statx nor file_getattr(2) reports it.
    pub fn of_stat(stat: &Stat, flags: Option<IFlags>) -> Attributes {
        let has = |attribute| stat.attributes.contains(attribute);
        Attributes {
            immutable: has(StatxAttributes::IMMUTABLE),
            append_only: has(StatxAttributes::APPEND),
            verity: has(StatxAttributes::VERITY),
            nocow: flags.is_some_and(|flags| flags.contains(IFlags::NOCOW)),
        }
    }
}

/// What a regular file is classified by, whichever way it was found out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub key: InodeKey,
    /// The owner, as the mount it was reached through maps it.
    pub uid: u32,
    pub attributes: Attributes,
    /// Of the subvolume it is in.
    pub readonly_subvolume: bool,
    /// Of the mount it was reached through.
    pub readonly_mount: bool,
}

/// What a run classifies files by.
#[derive(Debug, Default)]
pub struct Rules {
    pub(super) policy: Policy,
    pub(super) unprivileged: bool,
    pub(super) euid: u32,
    /// The uid of [`Reason::UnknownOwner`], if there can be unmapped owners.
    pub(super) unmapped_uid: Option<u32>,
    pub(super) swapfiles: HashSet<InodeKey>,
    pub(super) excluded: HashSet<InodeKey>,
    /// Directory roots, which are walked once, as roots.
    pub(super) root_dirs: HashSet<InodeKey>,
}

impl Rules {
    /// Whether each owner is known for who it is. Then the uids that inode
    /// items have are those that statx reports.
    pub(crate) fn owners_mapped(&self) -> bool {
        self.unmapped_uid.is_none()
    }

    /// What limits the role of a file of which this is known. (What an
    /// unprivileged user may do with it, only the kernel can say:
    /// `Rules::may_read` and `Rules::may_write`.)
    pub fn reasons(&self, facts: &Facts) -> Reasons {
        let Attributes {
            immutable,
            append_only,
            verity,
            nocow,
        } = facts.attributes;
        [
            (self.excluded.contains(&facts.key), Reason::Excluded),
            (self.swapfiles.contains(&facts.key), Reason::Swapfile),
            (nocow, Reason::Nocow),
            (immutable, Reason::Immutable),
            (append_only, Reason::AppendOnly),
            (verity, Reason::Verity),
            (facts.readonly_subvolume, Reason::ReadonlySubvolume),
            (facts.readonly_mount, Reason::ReadonlyMount),
            (self.unmapped_uid == Some(facts.uid), Reason::UnknownOwner),
        ]
        .into_iter()
        .filter_map(|(holds, reason)| holds.then_some(reason))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use rustix::fs::FileType;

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

    fn facts(attributes: Attributes) -> Facts {
        Facts {
            key: (256, 257),
            uid: 1000,
            attributes,
            readonly_subvolume: false,
            readonly_mount: false,
        }
    }

    /// An inode's flags mean the same whether its item or statx tells them.
    #[test]
    fn items_and_statx_classify_alike() {
        let zero = crate::sys::Timestamp { sec: 0, nsec: 0 };
        let item = |flags| InodeItem {
            generation: 7,
            size: 1,
            nlink: 1,
            uid: 1000,
            mode: 0o100_644,
            flags,
            ctime: zero,
            mtime: zero,
        };
        let stat = |attributes| Stat {
            file_type: FileType::RegularFile,
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            nlink: 1,
            dev: 1,
            ino: 257,
            size: 1,
            mtime: zero,
            ctime: zero,
            mnt_id: 1,
            subvol: Some(256),
            attributes,
            attributes_mask: attributes,
        };
        let none = StatxAttributes::empty();
        let nodatasum = uapi::BTRFS_INODE_NODATASUM;
        let nocow = nodatasum | uapi::BTRFS_INODE_NODATACOW;
        for (flags, attributes, iflags, reason) in [
            (0, none, None, None),
            (nodatasum, none, Some(IFlags::empty()), None),
            (nocow, none, Some(IFlags::NOCOW), Some(Reason::Nocow)),
            (
                uapi::BTRFS_INODE_IMMUTABLE,
                StatxAttributes::IMMUTABLE,
                None,
                Some(Reason::Immutable),
            ),
            (
                uapi::BTRFS_INODE_APPEND,
                StatxAttributes::APPEND,
                None,
                Some(Reason::AppendOnly),
            ),
            (
                uapi::BTRFS_INODE_RO_VERITY,
                StatxAttributes::VERITY,
                None,
                Some(Reason::Verity),
            ),
        ] {
            let by_item = Attributes::of_item(&item(flags));
            assert_eq!(by_item, Attributes::of_stat(&stat(attributes), iflags));
            let reasons = Rules::default().reasons(&facts(by_item));
            assert_eq!(reasons, reason.into_iter().collect(), "{flags:#x}");
        }
    }

    #[test]
    fn rules_name_inodes_and_owners() {
        let rules = Rules {
            unmapped_uid: Some(65534),
            swapfiles: HashSet::from([(256, 300)]),
            excluded: HashSet::from([(256, 257), (5, 300)]),
            ..Rules::default()
        };
        let plain = facts(Attributes::default());
        let of = |facts: Facts| rules.reasons(&facts).iter().collect::<Vec<_>>();
        assert_eq!(of(plain), [Reason::Excluded]);
        let other = Facts {
            key: (256, 300),
            uid: 65534,
            readonly_subvolume: true,
            readonly_mount: true,
            ..plain
        };
        let all = [
            Reason::Swapfile,
            Reason::ReadonlySubvolume,
            Reason::ReadonlyMount,
            Reason::UnknownOwner,
        ];
        assert_eq!(of(other), all);
    }

    #[test]
    fn role_is_the_most_restrictive_limit() {
        let strict = Policy::default();
        let none = Reasons::default();
        assert_eq!(none.role(strict), Some(Role::SourceAndDestination));

        let ro: Reasons = [Reason::ReadonlySubvolume, Reason::Immutable]
            .into_iter()
            .collect();
        assert_eq!(ro.role(strict), Some(Role::SourceOnly));

        let nocow_ro: Reasons = [Reason::Nocow, Reason::ReadonlyMount].into_iter().collect();
        assert_eq!(nocow_ro.role(strict), None);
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
        assert_eq!(nocow.role(both), Some(Role::SourceAndDestination));
        let ro_subvol: Reasons = [Reason::ReadonlySubvolume].into_iter().collect();
        assert_eq!(ro_subvol.role(both), Some(Role::SourceAndDestination));

        // --modify-readonly covers subvolumes, not mounts or other owners.
        for reason in [
            Reason::ReadonlyMount,
            Reason::NotWritable,
            Reason::Immutable,
        ] {
            let reasons: Reasons = [Reason::ReadonlySubvolume, reason].into_iter().collect();
            assert_eq!(reasons.role(both), Some(Role::SourceOnly), "{reason:?}");
        }
        // A swapfile stays out even with --include-nocow (swapfiles are NOCOW).
        let swap: Reasons = [Reason::Nocow, Reason::Swapfile].into_iter().collect();
        assert_eq!(swap.role(both), None);
    }
}

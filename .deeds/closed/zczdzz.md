# Whole-filesystem scope (--filesystem): every subvolume, including unmounted ones (root)

docs/design.md "Scope". Root only. Enumerate subvolumes from the root tree,
open each subvolume root by handle through the given mount, walk them with the
same admission rules, display paths via INO_LOOKUP/GET_SUBVOL_INFO relative to
the top level. Explicit grant: a plain PATH never expands to it. Census
`Outside` refs then shrink to genuinely external ones (deleted-pending roots).
Status block lists all subvolumes with roles. Refused in unprivileged mode
with a clear message.

Closed: Whole-filesystem scope via private open_tree mount copy; subvolumes listed from root tree; fs:/ display paths.

# Cache trust: accept owned symlinks and user-private-group modes for user caches; empty cache file

Acceptance review: common home layouts make every unprivileged run go
uncached with a warning: `~/.cache` as a symlink (to an owned 0700 dir), and
`~/.cache` or `$HOME` at 0775 under user-private-group distros (umask 002).
Decision (unprivileged caches only; root's /var/cache stays strict): accept
symlinks in the cache path that are owned by root or the effective user,
resolving them step by step with the same descriptor-based checks on the
target chain; accept group-writable directories whose group is the effective
user's own primary group *and* has no other members (if membership can't be
established cheaply and safely without NSS in a root context, accept gid ==
egid only in unprivileged runs, where the cache holds only hashes of files
the user can already read, and document the reasoning: worst case is
poisoned hints, which cost work, never data). Also: a zero-length cache file
(e.g. after `: > cache` to reset it) is stuck forever as "wrong magic; left
alone" — treat an empty regular file owned by the user as replaceable.
